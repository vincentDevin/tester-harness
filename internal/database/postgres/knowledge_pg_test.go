package postgres

import (
	"context"
	"testing"

	"github.com/google/uuid"
)

// unitVec returns a 768-dim unit vector with 1.0 at idx — deterministic
// embeddings for exact similarity assertions (dim 768 = vector(768) in
// migration 0002, nomic-embed-text shape).
func unitVec(idx int) []float32 {
	v := make([]float32, 768)
	v[idx] = 1.0
	return v
}

// TestKnowledgeChunkVectorSearchRoundTrip pins the pgvector path end to end:
// item create, atomic chunk replace, HNSW cosine VectorSearch ranking, and
// the index-status helpers. This is also the harness canary — it exercises
// the AfterConnect pgvector type registration, so a non-pgvector database
// image fails HERE loudly instead of subtly elsewhere.
func TestKnowledgeChunkVectorSearchRoundTrip(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	store := NewKnowledge(pool)
	ctx := context.Background()

	itemA, itemB := uuid.NewString(), uuid.NewString()
	for _, item := range []KnowledgeItem{
		{ID: itemA, Category: "web", Title: "SQLi notes", FilePath: "web/sqli.md", Content: "sqli content", ContentHash: "h1"},
		{ID: itemB, Category: "network", Title: "Nmap notes", FilePath: "net/nmap.md", Content: "nmap content", ContentHash: "h2"},
	} {
		if err := store.CreateItem(ctx, item); err != nil {
			t.Fatalf("CreateItem(%s): %v", item.Title, err)
		}
	}

	if ids, err := store.UnindexedItemIDs(ctx); err != nil || len(ids) != 2 {
		t.Fatalf("UnindexedItemIDs before chunks = (%v, %v), want both items", ids, err)
	}

	if err := store.ReplaceChunks(ctx, itemA, []ChunkInsert{
		{ID: uuid.NewString(), ChunkIndex: 0, ChunkText: "sqli chunk", Embedding: unitVec(0)},
	}); err != nil {
		t.Fatalf("ReplaceChunks(A): %v", err)
	}
	if err := store.ReplaceChunks(ctx, itemB, []ChunkInsert{
		{ID: uuid.NewString(), ChunkIndex: 0, ChunkText: "nmap chunk", Embedding: unitVec(1)},
	}); err != nil {
		t.Fatalf("ReplaceChunks(B): %v", err)
	}

	// Query with A's exact embedding: A must rank first with similarity ~1,
	// B trails with ~0 (orthogonal unit vectors under cosine).
	hits, err := store.VectorSearch(ctx, unitVec(0), "", 5)
	if err != nil {
		t.Fatalf("VectorSearch = %v, want nil (pgvector canary)", err)
	}
	if len(hits) != 2 {
		t.Fatalf("hits = %d, want 2", len(hits))
	}
	if hits[0].ItemID != itemA || hits[0].ChunkText != "sqli chunk" {
		t.Errorf("top hit = %+v, want item A's chunk", hits[0])
	}
	if hits[0].Similarity < 0.99 {
		t.Errorf("top similarity = %v, want ~1.0 for an identical vector", hits[0].Similarity)
	}
	if hits[1].Similarity > 0.01 {
		t.Errorf("second similarity = %v, want ~0 for an orthogonal vector", hits[1].Similarity)
	}

	// Category filter narrows to B's category only.
	hits, err = store.VectorSearch(ctx, unitVec(0), "network", 5)
	if err != nil {
		t.Fatalf("VectorSearch(category) = %v, want nil", err)
	}
	if len(hits) != 1 || hits[0].ItemID != itemB {
		t.Errorf("category-filtered hits = %+v, want only item B", hits)
	}

	// ReplaceChunks is atomic delete+insert: re-replacing A leaves exactly
	// the new chunk.
	if err := store.ReplaceChunks(ctx, itemA, []ChunkInsert{
		{ID: uuid.NewString(), ChunkIndex: 0, ChunkText: "sqli chunk v2", Embedding: unitVec(2)},
	}); err != nil {
		t.Fatalf("ReplaceChunks(A, v2): %v", err)
	}
	chunks, err := store.LoadChunksForItem(ctx, itemA)
	if err != nil || len(chunks) != 1 || chunks[0].ChunkText != "sqli chunk v2" {
		t.Errorf("chunks after replace = %+v (%v), want only v2", chunks, err)
	}

	if ids, err := store.UnindexedItemIDs(ctx); err != nil || len(ids) != 0 {
		t.Errorf("UnindexedItemIDs once chunks exist = (%v, %v), want none", ids, err)
	}
}
