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

	"go.uber.org/zap"
)

const testDim = 768

func newStore(t *testing.T) (*pgdb.Knowledge, *pgdb.Pool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatalf("postgres.New: %v", err)
	}
	t.Cleanup(pool.Close)
	return pgdb.NewKnowledge(pool), pool
}

// unitVec returns a vector whose cosine similarity to the e0 axis is cos.
func unitVec(cos float64) []float32 {
	v := make([]float32, testDim)
	v[0] = float32(cos)
	v[1] = float32(math.Sqrt(1 - cos*cos))
	return v
}

// embedServer answers every embedding request with fn(input); a nil vector
// yields a 500.
func embedServer(t *testing.T, fn func(input string) []float64) *Embedder {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req EmbeddingRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.Input) != 1 {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		vec := fn(req.Input[0])
		if vec == nil {
			http.Error(w, `{"error":{"type":"server_error","message":"down"}}`, http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(EmbeddingResponse{Data: []EmbeddingData{{Embedding: vec}}})
	}))
	t.Cleanup(srv.Close)
	return NewEmbedder(&config.KnowledgeConfig{
		Embedding: config.EmbeddingConfig{Model: "fake", BaseURL: srv.URL, APIKey: "k"},
	}, nil, zap.NewNop())
}

func vec64(v []float32) []float64 {
	out := make([]float64, len(v))
	for i, x := range v {
		out[i] = float64(x)
	}
	return out
}
