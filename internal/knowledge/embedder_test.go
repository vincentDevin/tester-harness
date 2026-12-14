package knowledge

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"tester-harness/internal/config"

	"go.uber.org/zap"
)

// embeddingJSON is an embeddings response holding one vector of n values,
// starting with head.
func embeddingJSON(n int, head ...float64) string {
	vec := make([]float64, n)
	copy(vec, head)
	b, _ := json.Marshal(EmbeddingResponse{Data: []EmbeddingData{{Embedding: vec}}})
	return string(b)
}

func embedderFor(url, key string, openAI *config.OpenAIConfig) *Embedder {
	return NewEmbedder(&config.KnowledgeConfig{
		Embedding: config.EmbeddingConfig{BaseURL: url, APIKey: key},
	}, openAI, zap.NewNop())
}

func TestEmbedTextSuccess(t *testing.T) {
	t.Parallel()
	var gotAuth, gotPath, gotCT string
	var gotReq EmbeddingRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth, gotPath, gotCT = r.Header.Get("Authorization"), r.URL.Path, r.Header.Get("Content-Type")
		_ = json.NewDecoder(r.Body).Decode(&gotReq)
		_, _ = io.WriteString(w, embeddingJSON(EmbeddingDimensions, 0.5, -1.25, 2))
	}))
	defer srv.Close()

	// Trailing slash and surrounding whitespace in the base URL are tolerated.
	got, err := embedderFor("  "+srv.URL+"/ ", " key-1 ", nil).EmbedText(context.Background(), "hello")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != EmbeddingDimensions || got[0] != 0.5 || got[1] != -1.25 || got[2] != 2 {
		t.Errorf("embedding = %v", got)
	}
	if gotPath != "/embeddings" || gotAuth != "Bearer key-1" || gotCT != "application/json" {
		t.Errorf("request path=%q auth=%q ct=%q", gotPath, gotAuth, gotCT)
	}
	if gotReq.Model != "text-embedding-3-small" || len(gotReq.Input) != 1 || gotReq.Input[0] != "hello" {
		t.Errorf("request body = %+v (default model expected)", gotReq)
	}
	if gotReq.Dimensions != EmbeddingDimensions {
		t.Errorf("dimensions = %d, want %d asked of a text-embedding-3 model", gotReq.Dimensions, EmbeddingDimensions)
	}
}

func TestEmbedTextConfiguredModelAndFallbackKey(t *testing.T) {
	t.Parallel()
	var gotAuth, gotModel string
	gotDims := -1
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		var req EmbeddingRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		gotModel, gotDims = req.Model, req.Dimensions
		_, _ = io.WriteString(w, embeddingJSON(EmbeddingDimensions, 1))
	}))
	defer srv.Close()

	e := NewEmbedder(&config.KnowledgeConfig{
		Embedding: config.EmbeddingConfig{Model: "custom-model", BaseURL: srv.URL},
	}, &config.OpenAIConfig{APIKey: "shared-key"}, zap.NewNop())
	if _, err := e.EmbedText(context.Background(), "x"); err != nil {
		t.Fatal(err)
	}
	if gotAuth != "Bearer shared-key" || gotModel != "custom-model" {
		t.Errorf("auth=%q model=%q", gotAuth, gotModel)
	}
	if gotDims != 0 {
		t.Errorf("dimensions = %d, want it left out for a model outside the text-embedding-3 family", gotDims)
	}
}

// A model that answers with the wrong width fails with an error that says so,
// instead of a vector the knowledge store would refuse on insert.
func TestEmbedTextRejectsTheWrongWidth(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, embeddingJSON(1536, 1))
	}))
	defer srv.Close()
	_, err := embedderFor(srv.URL, "k", nil).EmbedText(context.Background(), "x")
	if err == nil || !strings.Contains(err.Error(), "returned 1536 values") || !strings.Contains(err.Error(), "768") {
		t.Fatalf("EmbedText = %v, want an error naming 1536 and 768", err)
	}
}

func TestEmbedTextMissingKey(t *testing.T) {
	t.Parallel()
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	defer srv.Close()

	for _, e := range []*Embedder{
		embedderFor(srv.URL, "  ", nil),
		embedderFor(srv.URL, "", &config.OpenAIConfig{}),
	} {
		_, err := e.EmbedText(context.Background(), "x")
		if err == nil || !strings.Contains(err.Error(), "API key not configured") {
			t.Errorf("err = %v", err)
		}
	}
	if called {
		t.Error("request must not be sent without a key")
	}
}

func TestEmbedTextFailures(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("z", 800)
	tests := []struct {
		name    string
		status  int
		body    string
		want    []string
		notWant string
	}{
		{"api error body", 429, `{"error":{"type":"rate_limit","message":"slow down"}}`, []string{"status: 429", "type=rate_limit", "message=slow down"}, ""},
		{"non-200 without error object", 500, `{"data":[]}`, []string{"HTTP request failed", "status: 500"}, ""},
		{"non-200 long body truncated", 502, `{"detail":"` + long + `"}`, []string{"HTTP request failed", "..."}, long},
		{"malformed json", 200, `<html>nope</html>`, []string{"failed to parse response", "status: 200", "Response preview: <html>"}, ""},
		{"malformed long json truncated", 200, "{" + long, []string{"failed to parse response", "..."}, long},
		{"empty body", 200, ``, []string{"failed to parse response"}, ""},
		{"no data", 200, `{"data":[]}`, []string{"no embedding data received"}, ""},
		{"no data long body", 200, `{"data":[],"pad":"` + long + `"}`, []string{"no embedding data received", "..."}, long},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tt.status)
				_, _ = io.WriteString(w, tt.body)
			}))
			defer srv.Close()
			_, err := embedderFor(srv.URL, "k", nil).EmbedText(context.Background(), "q")
			if err == nil {
				t.Fatal("expected error")
			}
			for _, w := range tt.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q missing %q", err, w)
				}
			}
			if tt.notWant != "" && strings.Contains(err.Error(), tt.notWant) {
				t.Error("error should not embed the full oversized body")
			}
		})
	}
}

func TestEmbedTextTransportErrors(t *testing.T) {
	t.Parallel()

	// Context cancelled before the request is sent.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, embeddingJSON(EmbeddingDimensions, 1))
	}))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := embedderFor(srv.URL, "k", nil).EmbedText(ctx, "q"); err == nil || !strings.Contains(err.Error(), "failed to send request") {
		t.Errorf("cancelled ctx err = %v", err)
	}

	// Server gone: connection refused.
	srv.Close()
	if _, err := embedderFor(srv.URL, "k", nil).EmbedText(context.Background(), "q"); err == nil || !strings.Contains(err.Error(), "failed to send request") {
		t.Errorf("closed server err = %v", err)
	}

	// Unusable URL fails at request construction.
	if _, err := embedderFor("http://bad host", "k", nil).EmbedText(context.Background(), "q"); err == nil || !strings.Contains(err.Error(), "failed to create request") {
		t.Errorf("bad url err = %v", err)
	}
}

// The embeddings endpoint is reached through the egress governor: one pinned
// client, reused, named in the User-Agent.
func TestEmbedderClientThroughEgress(t *testing.T) {
	t.Parallel()
	var ua string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ua = r.Header.Get("User-Agent")
		_, _ = io.WriteString(w, embeddingJSON(EmbeddingDimensions, 1))
	}))
	defer srv.Close()
	e := embedderFor(srv.URL, "k", nil).WithEgress(nil)
	if _, err := e.EmbedText(context.Background(), "a"); err != nil {
		t.Fatal(err)
	}
	first := e.client
	if _, err := e.EmbedText(context.Background(), "b"); err != nil || e.client != first {
		t.Errorf("the pinned client must be reused: %v", err)
	}
	if ua != "tester-harness/embeddings" {
		t.Errorf("User-Agent = %q", ua)
	}
	if _, err := embedderFor("ftp://models.example.com", "k", nil).EmbedText(context.Background(), "x"); err == nil || !strings.Contains(err.Error(), "embeddings endpoint") {
		t.Errorf("a non-http endpoint must be refused, got %v", err)
	}
}
