package knowledge

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"tester-harness/internal/config"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/testkit/pgtest"

	"github.com/google/uuid"
	"go.uber.org/zap"
)

// This file completes the audit's knowledge target (P2-14 Wave-2 correction:
// bm25Score + ChunkText + THE THRESHOLD-RELAX LADDER; cosineSimilarity is
// dead). The ladder lives inside Search, entangled with pg + the embedder,
// so it lands here with the P2-12 harness: real pgvector rows + an httptest
// embedding endpoint that maps query strings to engineered vectors with
// exact cosine similarities against the stored chunk.

// ladderVec returns a 768-dim vector whose cosine similarity against
// unit-vector e0 is exactly cos.
func ladderVec(cos float64) []float64 {
	v := make([]float64, 768)
	v[0] = cos
	v[1] = math.Sqrt(1 - cos*cos)
	return v
}

// newLadderRetriever provisions a migrated database with ONE chunk
// (embedding e0, title "Alpha Notes") and a Retriever whose embedder maps
// query text -> vector via the queries table.
func newLadderRetriever(t *testing.T, queries map[string][]float64) *Retriever {
	t.Helper()

	dsn := pgtest.Acquire(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	pool, err := pgdb.New(ctx, dsn, zap.NewNop())
	if err != nil {
		t.Fatalf("postgres.New = %v, want nil", err)
	}
	t.Cleanup(pool.Close)

	store := pgdb.NewKnowledge(pool)
	itemID := uuid.NewString()
	if err := store.CreateItem(ctx, pgdb.KnowledgeItem{
		ID: itemID, Category: "web", Title: "Alpha Notes",
		FilePath: "web/alpha.md", Content: "alpha exploitation notes", ContentHash: "h1",
	}); err != nil {
		t.Fatalf("seed item: %v", err)
	}
	e0 := make([]float32, 768)
	e0[0] = 1
	if err := store.ReplaceChunks(ctx, itemID, []pgdb.ChunkInsert{
		{ID: uuid.NewString(), ChunkIndex: 0, ChunkText: "alpha exploitation notes body", Embedding: e0},
	}); err != nil {
		t.Fatalf("seed chunk: %v", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req EmbeddingRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.Input) != 1 {
			t.Errorf("bad embedding request: %v", err)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		vec, ok := queries[req.Input[0]]
		if !ok {
			t.Errorf("unexpected embedding query %q", req.Input[0])
			http.Error(w, "unknown query", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(EmbeddingResponse{Data: []EmbeddingData{{Embedding: vec, Index: 0}}})
	}))
	t.Cleanup(srv.Close)

	knowledgeCfg := &config.KnowledgeConfig{
		Embedding: config.EmbeddingConfig{
			Provider: "openai", Model: "fake-embed", BaseURL: srv.URL, APIKey: "k",
		},
	}
	embedder := NewEmbedder(knowledgeCfg, nil, zap.NewNop())

	return NewRetriever(store, embedder, &RetrievalConfig{TopK: 5, SimilarityThreshold: 0.7, HybridWeight: 0.7}, zap.NewNop())
}

// TestSearchThresholdRelaxLadder pins every rung of the Search filtering
// ladder against real pgvector similarities:
//
//	rung 1 — sim >= threshold passes directly;
//	rung 2 — non-strict + NO keyword match: cross-language relax to
//	         max(0.85*t, 0.6) admits sim 0.65 under threshold 0.7;
//	rung 3 — strict mode (t >= 0.8): no relaxation, no fallback — empty;
//	rung 4 — non-strict + keyword match: per-candidate relax to
//	         max(0.85*eff, 0.55) admits sim 0.62;
//	rung 5 — the 0.55 top-K fallback admits sim 0.58 that failed rung 2;
//	rung 6 — maxSim < 0.55: genuinely irrelevant, empty result.
//
// Query strings deliberately share no terms with the chunk/category/title
// except the rung-4 case ("alpha notes ..."), whose title BM25 > 0.3 flips
// hasStrongKeywordMatch.
func TestSearchThresholdRelaxLadder(t *testing.T) {
	r := newLadderRetriever(t, map[string][]float64{
		"zz exact":      ladderVec(0.99),
		"zz mid":        ladderVec(0.65),
		"zz low":        ladderVec(0.58),
		"zz tiny":       ladderVec(0.30),
		"alpha notes q": ladderVec(0.62),
	})
	ctx := context.Background()

	tests := []struct {
		name      string
		query     string
		threshold float64
		wantHits  int
	}{
		{"rung 1: above threshold passes", "zz exact", 0.7, 1},
		{"rung 2: cross-language relax admits 0.65", "zz mid", 0.7, 1},
		{"rung 3: strict mode refuses 0.65", "zz mid", 0.85, 0},
		{"rung 4: keyword relax admits 0.62", "alpha notes q", 0.7, 1},
		{"rung 5: 0.55 fallback admits 0.58", "zz low", 0.7, 1},
		{"rung 6: below 0.55 returns empty", "zz tiny", 0.7, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			results, err := r.Search(ctx, &SearchRequest{Query: tt.query, Threshold: tt.threshold})
			if err != nil {
				t.Fatalf("Search = %v, want nil", err)
			}
			if len(results) != tt.wantHits {
				sims := make([]float64, 0, len(results))
				for _, res := range results {
					sims = append(sims, res.Similarity)
				}
				t.Fatalf("hits = %d (sims %v), want %d", len(results), sims, tt.wantHits)
			}
			if tt.wantHits == 1 && results[0].Item.Title != "Alpha Notes" {
				t.Errorf("hit = %+v, want the seeded chunk", results[0].Item)
			}
		})
	}

	if _, err := r.Search(ctx, &SearchRequest{Query: ""}); err == nil {
		t.Error("Search(empty query) = nil error, want rejection")
	}
}
