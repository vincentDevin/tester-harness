package knowledge

import (
	"context"
	"fmt"
	"testing"

	"github.com/google/uuid"
	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
)

func TestSearchKeepsDocumentsInScoreOrder(t *testing.T) {
	t.Parallel()
	store, _ := newStore(t)
	sims := []float64{0.89, 0.97, 0.91, 0.99, 0.93, 0.95}
	for i, sim := range sims {
		id := seedItem(t, store, "web", fmt.Sprintf("Doc%d", i), "x")
		if err := store.ReplaceChunks(context.Background(), id, []pgdb.ChunkInsert{
			{ID: uuid.NewString(), ChunkIndex: 0, ChunkText: "filler", Embedding: unitVec(sim)},
		}); err != nil {
			t.Fatal(err)
		}
	}

	var seen []string
	r := NewRetriever(store, queryEmbedder(t, &seen), &RetrievalConfig{TopK: 10, SimilarityThreshold: 0.8, HybridWeight: 1}, zap.NewNop())
	res, err := r.Search(context.Background(), &SearchRequest{Query: "zz"})
	if err != nil || len(res) != len(sims) {
		t.Fatalf("results = %d, %v; want %d", len(res), err, len(sims))
	}
	for i := 1; i < len(res); i++ {
		if res[i-1].Score < res[i].Score {
			t.Fatalf("result %d (%s, %.2f) ranks above a better match %d (%s, %.2f)",
				i-1, res[i-1].Item.Title, res[i-1].Score, i, res[i].Item.Title, res[i].Score)
		}
	}
}
