package builtin

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"tester-harness/internal/config"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/knowledge"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
)

const knowledgeToolsDim = 768

func knowledgeToolsVec(cos float64) []float32 {
	v := make([]float32, knowledgeToolsDim)
	v[0] = float32(cos)
	v[1] = float32(math.Sqrt(1 - cos*cos))
	return v
}

// newKnowledgeToolsServer returns a server with the knowledge tools registered
// over a seeded store and a stub embedding endpoint: every query embeds to the
// unit vector e0, except "nomatch" (orthogonal) and "boom" (HTTP 500).
func newKnowledgeToolsServer(t *testing.T, bus events.Bus) *mcp.Server {
	t.Helper()
	pool := covAPool(t)
	ctx := context.Background()
	store := pgdb.NewKnowledge(pool)

	seed := func(category, title, path string, chunks ...pgdb.ChunkInsert) {
		t.Helper()
		id := uuid.NewString()
		if err := store.CreateItem(ctx, pgdb.KnowledgeItem{
			ID: id, Category: category, Title: title, FilePath: path, Content: title + " body", ContentHash: path,
		}); err != nil {
			t.Fatal(err)
		}
		if err := store.ReplaceChunks(ctx, id, chunks); err != nil {
			t.Fatal(err)
		}
	}
	seed("web", "Alpha Injection", "web/alpha.md",
		pgdb.ChunkInsert{ID: uuid.NewString(), ChunkIndex: 1, ChunkText: "second alpha chunk about escaping", Embedding: knowledgeToolsVec(0.9)},
		pgdb.ChunkInsert{ID: uuid.NewString(), ChunkIndex: 0, ChunkText: "first alpha chunk about injection", Embedding: knowledgeToolsVec(1)},
	)
	seed("network", "Beta Pivoting", "net/beta.md",
		pgdb.ChunkInsert{ID: uuid.NewString(), ChunkIndex: 0, ChunkText: "beta chunk about tunnelling", Embedding: knowledgeToolsVec(0.8)},
	)

	embed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req knowledge.EmbeddingRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.Input) != 1 {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		var vec []float64
		switch {
		case strings.Contains(req.Input[0], "boom"):
			http.Error(w, "embedding backend down", http.StatusInternalServerError)
			return
		case strings.Contains(req.Input[0], "nomatch"):
			vec = make([]float64, knowledgeToolsDim)
			vec[knowledgeToolsDim-1] = 1
		default:
			vec = make([]float64, knowledgeToolsDim)
			vec[0] = 1
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(knowledge.EmbeddingResponse{Data: []knowledge.EmbeddingData{{Embedding: vec}}})
	}))
	t.Cleanup(embed.Close)
	embedder := knowledge.NewEmbedder(&config.KnowledgeConfig{
		Embedding: config.EmbeddingConfig{Provider: "openai", Model: "stub-embed", BaseURL: embed.URL, APIKey: "k"},
	}, nil, zap.NewNop())
	retriever := knowledge.NewRetriever(store, embedder, &knowledge.RetrievalConfig{TopK: 5, SimilarityThreshold: 0.5, HybridWeight: 0.7}, zap.NewNop())

	srv := mcp.NewServer(zap.NewNop())
	RegisterKnowledgeTool(srv, retriever, knowledge.NewManager(store, t.TempDir(), zap.NewNop()), bus, zap.NewNop())
	return srv
}

func TestKnowledgeToolsListRiskTypes(t *testing.T) {
	t.Parallel()
	srv := newKnowledgeToolsServer(t, nil)
	text, isErr := covACall(t, srv, context.Background(), mcp.ToolListKnowledgeRiskTypes, nil)
	if isErr || !strings.Contains(text, "contains 2 risk types") || !strings.Contains(text, "1. network") || !strings.Contains(text, "2. web") || !strings.Contains(text, mcp.ToolSearchKnowledgeBase) {
		t.Errorf("risk types = %v %q", isErr, text)
	}
}

func TestKnowledgeToolsListRiskTypesEmptyAndFailing(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	empty := mcp.NewServer(zap.NewNop())
	pool := covAPool(t)
	store := pgdb.NewKnowledge(pool)
	RegisterKnowledgeTool(empty, knowledge.NewRetriever(store, nil, &knowledge.RetrievalConfig{}, zap.NewNop()), knowledge.NewManager(store, t.TempDir(), zap.NewNop()), nil, zap.NewNop())
	if text, isErr := covACall(t, empty, ctx, mcp.ToolListKnowledgeRiskTypes, nil); isErr || !strings.Contains(text, "No risk types found") {
		t.Errorf("empty base = %v %q", isErr, text)
	}

	dead, err := pgdb.New(ctx, covADSN(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	dead.Close()
	failing := mcp.NewServer(zap.NewNop())
	deadStore := pgdb.NewKnowledge(dead)
	RegisterKnowledgeTool(failing, knowledge.NewRetriever(deadStore, nil, &knowledge.RetrievalConfig{}, zap.NewNop()), knowledge.NewManager(deadStore, t.TempDir(), zap.NewNop()), nil, zap.NewNop())
	if text, isErr := covACall(t, failing, ctx, mcp.ToolListKnowledgeRiskTypes, nil); !isErr || !strings.Contains(text, "Failed to get risk type list") {
		t.Errorf("failing store = %v %q", isErr, text)
	}
}

func TestKnowledgeToolsSearch(t *testing.T) {
	t.Parallel()
	bus := &covABus{}
	srv := newKnowledgeToolsServer(t, bus)
	ctx := context.Background()

	for _, args := range []map[string]any{{}, {"query": ""}, {"query": 5}} {
		if text, isErr := covACall(t, srv, ctx, mcp.ToolSearchKnowledgeBase, args); !isErr || !strings.Contains(text, "query parameter cannot be empty") {
			t.Errorf("search %v = %v %q", args, isErr, text)
		}
	}
	if text, isErr := covACall(t, srv, ctx, mcp.ToolSearchKnowledgeBase, map[string]any{"query": "boom"}); !isErr || !strings.Contains(text, "Retrieval failed") {
		t.Errorf("embedding failure = %v %q", isErr, text)
	}
	text, isErr := covACall(t, srv, ctx, mcp.ToolSearchKnowledgeBase, map[string]any{"query": "nomatch"})
	if isErr || !strings.Contains(text, "No knowledge found related to query 'nomatch'") {
		t.Errorf("no match = %v %q", isErr, text)
	}
	if n := len(bus.ofType(events.TypeKnowledgeRetrieved)); n != 0 {
		t.Errorf("failed or empty searches published %d retrieval events", n)
	}

	// Chunks of one entry group together in document order with the best marked; entries rank by score.
	bound, err := sandbox.BindEngagement(ctx, 42, "", "app.example.com", nil, sandbox.EngagementState{})
	if err != nil {
		t.Fatal(err)
	}
	text, isErr = covACall(t, srv, bound, mcp.ToolSearchKnowledgeBase, map[string]any{"query": "injection escaping"})
	if isErr {
		t.Fatalf("search = %q", text)
	}
	for _, want := range []string{
		"--- Result 1 ", "Source: [web] Alpha Injection", "Content snippets (in document order):",
		"[Snippet 1 [Main Match]]\nfirst alpha chunk about injection", "[Snippet 2]\nsecond alpha chunk about escaping",
		"Source: [network] Beta Pivoting", "Content snippet:\nbeta chunk about tunnelling", "<!-- METADATA: ",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("search output missing %q:\n%s", want, text)
		}
	}
	if strings.Index(text, "Alpha Injection") > strings.Index(text, "Beta Pivoting") {
		t.Errorf("the higher-scoring entry must come first:\n%s", text)
	}
	meta := text[strings.Index(text, "<!-- METADATA: ")+len("<!-- METADATA: "):]
	meta = strings.TrimSuffix(strings.TrimSpace(meta), "-->")
	var parsed struct {
		Meta struct {
			IDs []string `json:"retrievedItemIDs"`
		} `json:"_metadata"`
	}
	if err := json.Unmarshal([]byte(meta), &parsed); err != nil || len(parsed.Meta.IDs) != 2 {
		t.Errorf("metadata = %q (%v), want two retrieved item ids", meta, err)
	}

	evs := bus.ofType(events.TypeKnowledgeRetrieved)
	if len(evs) != 1 || evs[0].Source != events.SourceAgent || evs[0].EngagementID != 42 || evs[0].Payload["query"] != "injection escaping" || evs[0].Payload["risk_type"] != "" {
		t.Fatalf("knowledge_retrieved events = %+v", evs)
	}

	// risk_type narrows the search; a gateway connection marks the event external.
	conn := srv.GatewayConnection(mcp.ClientIdentity{Key: "kb"}, "")
	text, isErr = covACall(t, srv, mcp.WithConnection(ctx, conn), mcp.ToolSearchKnowledgeBase, map[string]any{"query": "tunnelling", "risk_type": "network"})
	if isErr || !strings.Contains(text, "Beta Pivoting") || strings.Contains(text, "Alpha Injection") {
		t.Errorf("risk_type search = %v %q", isErr, text)
	}
	evs = bus.ofType(events.TypeKnowledgeRetrieved)
	if len(evs) != 2 || evs[1].Source != events.SourceMCPExternal || evs[1].ConnID != conn.ID || evs[1].Payload["risk_type"] != "network" {
		t.Errorf("connection retrieval event = %+v", evs)
	}
}
