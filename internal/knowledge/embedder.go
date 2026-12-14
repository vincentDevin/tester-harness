package knowledge

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"tester-harness/internal/config"
	"tester-harness/internal/egress"

	"go.uber.org/zap"
)

type Embedder struct {
	config       *config.KnowledgeConfig
	openAIConfig *config.OpenAIConfig
	logger       *zap.Logger

	egress *egress.Governor
	// clMu guards the client pinned to the embeddings endpoint, made on
	// first use and kept so calls share its connections.
	clMu     sync.Mutex
	client   *http.Client
	clientOf string
}

func NewEmbedder(cfg *config.KnowledgeConfig, openAIConfig *config.OpenAIConfig, logger *zap.Logger) *Embedder {
	return &Embedder{
		config:       cfg,
		openAIConfig: openAIConfig,
		logger:       logger,
	}
}

// WithEgress makes the embeddings client through g; nil applies the egress
// defaults.
func (e *Embedder) WithEgress(g *egress.Governor) *Embedder {
	e.egress = g
	return e
}

// clientFor returns the client pinned to the embeddings endpoint, an
// operator-configured service reached under the Infra policy.
func (e *Embedder) clientFor(baseURL string) (*http.Client, error) {
	e.clMu.Lock()
	defer e.clMu.Unlock()
	if e.client != nil && e.clientOf == baseURL {
		return e.client, nil
	}
	c, err := e.egress.InfraClient(baseURL, egress.Timeout(30*time.Second), egress.Purpose("embeddings"))
	if err != nil {
		return nil, err
	}
	e.client, e.clientOf = c, baseURL
	return c, nil
}

// EmbeddingDimensions is the width of knowledge_chunks.embedding, a
// vector(768) column. Every embedding must have exactly this many values.
const EmbeddingDimensions = 768

type EmbeddingRequest struct {
	Model string   `json:"model"`
	Input []string `json:"input"`
	// Dimensions asks a model that can shorten its output (the
	// text-embedding-3 family) for EmbeddingDimensions values.
	Dimensions int `json:"dimensions,omitempty"`
}

type EmbeddingResponse struct {
	Data  []EmbeddingData `json:"data"`
	Error *EmbeddingError `json:"error,omitempty"`
}

type EmbeddingData struct {
	Embedding []float64 `json:"embedding"`
	Index     int       `json:"index"`
}

type EmbeddingError struct {
	Message string `json:"message"`
	Type    string `json:"type"`
}

func (e *Embedder) EmbedText(ctx context.Context, text string) ([]float32, error) {
	model := e.config.Embedding.Model
	if model == "" {
		model = "text-embedding-3-small"
	}

	req := EmbeddingRequest{
		Model: model,
		Input: []string{text},
	}
	if strings.HasPrefix(model, "text-embedding-3") {
		req.Dimensions = EmbeddingDimensions
	}

	baseURL := strings.TrimSpace(e.config.Embedding.BaseURL)
	baseURL = strings.TrimSuffix(baseURL, "/")
	if baseURL == "" {
		baseURL = "https://api.openai.com/v1"
	}

	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %w", err)
	}

	requestURL := baseURL + "/embeddings"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, requestURL, strings.NewReader(string(body)))
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	httpReq.Header.Set("Content-Type", "application/json")

	apiKey := strings.TrimSpace(e.config.Embedding.APIKey)
	if apiKey == "" && e.openAIConfig != nil {
		apiKey = e.openAIConfig.APIKey
	}
	if apiKey == "" {
		return nil, fmt.Errorf("API key not configured")
	}
	httpReq.Header.Set("Authorization", "Bearer "+apiKey)

	httpClient, err := e.clientFor(baseURL)
	if err != nil {
		return nil, fmt.Errorf("embeddings endpoint: %w", err)
	}
	resp, err := httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("failed to send request: %w", err)
	}
	defer resp.Body.Close()

	bodyBytes := make([]byte, 0)
	buf := make([]byte, 4096)
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			bodyBytes = append(bodyBytes, buf[:n]...)
		}
		if err != nil {
			break
		}
	}

	requestBodyPreview := string(body)
	if len(requestBodyPreview) > 200 {
		requestBodyPreview = requestBodyPreview[:200] + "..."
	}
	e.logger.Debug("Embedding API request",
		zap.String("url", httpReq.URL.String()),
		zap.String("model", model),
		zap.String("requestBody", requestBodyPreview),
		zap.Int("status", resp.StatusCode),
		zap.Int("bodySize", len(bodyBytes)),
		zap.String("contentType", resp.Header.Get("Content-Type")),
	)

	var embeddingResp EmbeddingResponse
	if err := json.Unmarshal(bodyBytes, &embeddingResp); err != nil {

		bodyPreview := string(bodyBytes)
		if len(bodyPreview) > 500 {
			bodyPreview = bodyPreview[:500] + "..."
		}
		return nil, fmt.Errorf("failed to parse response (URL: %s, status: %d, response length: %d bytes): %w\nRequest body: %s\nResponse preview: %s",
			requestURL, resp.StatusCode, len(bodyBytes), err, requestBodyPreview, bodyPreview)
	}

	if embeddingResp.Error != nil {
		return nil, fmt.Errorf("OpenAI API error (status: %d): type=%s, message=%s",
			resp.StatusCode, embeddingResp.Error.Type, embeddingResp.Error.Message)
	}

	if resp.StatusCode != http.StatusOK {
		bodyPreview := string(bodyBytes)
		if len(bodyPreview) > 500 {
			bodyPreview = bodyPreview[:500] + "..."
		}
		return nil, fmt.Errorf("HTTP request failed (URL: %s, status: %d): response=%s", requestURL, resp.StatusCode, bodyPreview)
	}

	if len(embeddingResp.Data) == 0 {
		bodyPreview := string(bodyBytes)
		if len(bodyPreview) > 500 {
			bodyPreview = bodyPreview[:500] + "..."
		}
		return nil, fmt.Errorf("no embedding data received (status: %d, response length: %d bytes)\nResponse: %s",
			resp.StatusCode, len(bodyBytes), bodyPreview)
	}

	values := embeddingResp.Data[0].Embedding
	if len(values) != EmbeddingDimensions {
		return nil, fmt.Errorf("embedding model %q returned %d values, but the knowledge store holds %d-value vectors: "+
			"configure a %d-dimension model, or one that accepts a dimensions parameter", model, len(values),
			EmbeddingDimensions, EmbeddingDimensions)
	}
	embedding := make([]float32, len(values))
	for i, v := range values {
		embedding[i] = float32(v)
	}
	return embedding, nil
}
