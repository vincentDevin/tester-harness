package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestKnowledgeNilReceiver(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	if NewKnowledge(nil) != nil {
		t.Error("NewKnowledge(nil) must return a nil store")
	}
	var k *Knowledge
	errs := map[string]error{}
	errs["CreateItem"] = k.CreateItem(ctx, KnowledgeItem{})
	_, _, errs["Upsert"] = k.UpsertItemByPath(ctx, KnowledgeItem{})
	_, _, errs["UpsertFetched"] = k.UpsertFetchedItem(ctx, KnowledgeItem{})
	_, errs["GetItem"] = k.GetItem(ctx, "x")
	errs["DeleteItem"] = k.DeleteItem(ctx, "x")
	_, errs["Unindexed"] = k.UnindexedItemIDs(ctx)
	_, _, errs["ListItems"] = k.ListItems(ctx, "", 0, 0, false)
	_, errs["Categories"] = k.GetCategories(ctx)
	errs["ReplaceChunks"] = k.ReplaceChunks(ctx, "x", nil)
	_, errs["LoadChunks"] = k.LoadChunksForItem(ctx, "x")
	_, errs["VectorSearch"] = k.VectorSearch(ctx, []float32{1}, "", 1)
	for name, err := range errs {
		if err == nil || !strings.Contains(err.Error(), "not configured") {
			t.Errorf("%s = %v, want not-configured error", name, err)
		}
	}
}

func TestKnowledgeUpsertItemByPath(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewKnowledge(newTestPool(t))

	if _, _, err := store.UpsertItemByPath(ctx, KnowledgeItem{FilePath: "a.md"}); err == nil || !strings.Contains(err.Error(), "id required") {
		t.Fatalf("new item without id = %v", err)
	}

	id := uuid.NewString()
	created, isNew, err := store.UpsertItemByPath(ctx, KnowledgeItem{ID: id, Category: "web", Title: "T", FilePath: "a.md", Content: "v1", ContentHash: "h1"})
	if err != nil || !isNew || created.ID != id || created.CreatedAt.IsZero() {
		t.Fatalf("create = %+v, %v, %v", created, isNew, err)
	}

	// Identical content: no change, original id kept even when a new id is offered.
	same, changed, err := store.UpsertItemByPath(ctx, KnowledgeItem{ID: uuid.NewString(), Category: "web", Title: "T", FilePath: "a.md", Content: "v1", ContentHash: "h1"})
	if err != nil || changed || same.ID != id || same.Content != "v1" {
		t.Fatalf("unchanged = %+v, %v, %v", same, changed, err)
	}

	upd, changed, err := store.UpsertItemByPath(ctx, KnowledgeItem{ID: uuid.NewString(), Category: "net", Title: "T2", FilePath: "a.md", Content: "v2", ContentHash: "h2"})
	if err != nil || !changed || upd.ID != id || upd.Content != "v2" || upd.Category != "net" {
		t.Fatalf("changed = %+v, %v, %v", upd, changed, err)
	}
	if upd.UpdatedAt.Before(upd.CreatedAt) {
		t.Errorf("UpdatedAt %v before CreatedAt %v", upd.UpdatedAt, upd.CreatedAt)
	}

	got, err := store.GetItem(ctx, id)
	if err != nil || got.Content != "v2" || got.Title != "T2" || got.Category != "net" || got.ContentHash != "h2" {
		t.Fatalf("GetItem = %+v, %v", got, err)
	}
	if _, err := store.GetItem(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetItem(unknown) = %v, want ErrNotFound", err)
	}
	if err := store.DeleteItem(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetItem(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetItem after delete = %v", err)
	}
	if err := store.DeleteItem(ctx, id); err != nil {
		t.Errorf("deleting a missing item = %v, want nil (idempotent)", err)
	}
}

func TestKnowledgeListItemsAndCategories(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewKnowledge(newTestPool(t))

	for i, it := range []KnowledgeItem{
		{Category: "web", Title: "b", FilePath: "w/b.md", Content: "cb"},
		{Category: "web", Title: "a", FilePath: "w/a.md", Content: "ca"},
		{Category: "net", Title: "z", FilePath: "n/z.md", Content: "cz"},
	} {
		it.ID = uuid.NewString()
		it.ContentHash = string(rune('a' + i))
		if err := store.CreateItem(ctx, it); err != nil {
			t.Fatal(err)
		}
	}

	all, total, err := store.ListItems(ctx, "", 0, 0, false)
	if err != nil || total != 3 || len(all) != 3 {
		t.Fatalf("ListItems = %d/%d, %v", len(all), total, err)
	}
	if all[0].Category != "net" || all[1].Title != "a" || all[2].Title != "b" {
		t.Errorf("order = %s/%s, %s, %s, want category then title", all[0].Category, all[0].Title, all[1].Title, all[2].Title)
	}
	for _, it := range all {
		if it.Content != "" {
			t.Errorf("content must be blanked unless requested, got %q", it.Content)
		}
	}

	web, total, err := store.ListItems(ctx, "web", 1, 1, true)
	if err != nil || total != 2 || len(web) != 1 || web[0].Title != "b" || web[0].Content != "cb" {
		t.Fatalf("filtered page = %+v total %d, %v, want second web item with content", web, total, err)
	}

	cats, err := store.GetCategories(ctx)
	if err != nil || len(cats) != 2 || cats[0] != "net" || cats[1] != "web" {
		t.Errorf("GetCategories = %v, %v", cats, err)
	}
}

func TestKnowledgeChunksAndSearchBranches(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewKnowledge(newTestPool(t))

	a, b := uuid.NewString(), uuid.NewString()
	for _, it := range []KnowledgeItem{
		{ID: a, Category: "web", Title: "A", FilePath: "a.md", Content: "x", ContentHash: "1"},
		{ID: b, Category: "net", Title: "B", FilePath: "b.md", Content: "y", ContentHash: "2"},
	} {
		if err := store.CreateItem(ctx, it); err != nil {
			t.Fatal(err)
		}
	}
	// A chunk without an embedding does not count as indexed.
	if err := store.ReplaceChunks(ctx, a, []ChunkInsert{{ID: uuid.NewString(), ChunkIndex: 0, ChunkText: "plain"}}); err != nil {
		t.Fatal(err)
	}
	chunks, err := store.LoadChunksForItem(ctx, a)
	if err != nil || len(chunks) != 1 || chunks[0].Embedding != nil || chunks[0].ChunkText != "plain" {
		t.Fatalf("chunks = %+v, %v, want one chunk with nil embedding", chunks, err)
	}
	if ids, _ := store.UnindexedItemIDs(ctx); len(ids) != 2 {
		t.Errorf("unindexed = %v, want both", ids)
	}

	// Replace swaps the whole set, in chunk_index order on read.
	if err := store.ReplaceChunks(ctx, a, []ChunkInsert{
		{ID: uuid.NewString(), ChunkIndex: 1, ChunkText: "second", Embedding: unitVec(1)},
		{ID: uuid.NewString(), ChunkIndex: 0, ChunkText: "first", Embedding: unitVec(0)},
	}); err != nil {
		t.Fatal(err)
	}
	chunks, _ = store.LoadChunksForItem(ctx, a)
	if len(chunks) != 2 || chunks[0].ChunkText != "first" || len(chunks[0].Embedding) != 768 || chunks[0].Embedding[0] != 1 {
		t.Fatalf("replaced chunks = %+v", chunks)
	}
	if err := store.ReplaceChunks(ctx, b, []ChunkInsert{{ID: uuid.NewString(), ChunkText: "bee", Embedding: unitVec(0)}}); err != nil {
		t.Fatal(err)
	}
	if ids, _ := store.UnindexedItemIDs(ctx); len(ids) != 0 {
		t.Errorf("unindexed after embedding = %v, want none", ids)
	}

	// Category filter and the default topK (<=0 -> 5).
	hits, err := store.VectorSearch(ctx, unitVec(0), " net ", 0)
	if err == nil && len(hits) != 0 {
		t.Errorf("padded category must not match, got %d hits", len(hits))
	}
	hits, err = store.VectorSearch(ctx, unitVec(0), "net", -1)
	if err != nil || len(hits) != 1 || hits[0].ItemID != b || hits[0].Title != "B" || hits[0].Category != "net" || len(hits[0].Embedding) != 768 {
		t.Fatalf("category search = %+v, %v", hits, err)
	}
	hits, err = store.VectorSearch(ctx, unitVec(0), "", 1)
	if err != nil || len(hits) != 1 {
		t.Fatalf("topK=1 = %d hits, %v", len(hits), err)
	}
	if _, err := store.VectorSearch(ctx, nil, "", 3); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Errorf("empty query = %v", err)
	}
	// Wrong dimensionality fails in the database, wrapped.
	if _, err := store.VectorSearch(ctx, []float32{1, 2, 3}, "", 3); err == nil {
		t.Error("wrong-dim query = nil, want a dimension error")
	}

	// Insert failures roll back the clear: duplicate chunk ids within one call.
	dup := uuid.NewString()
	err = store.ReplaceChunks(ctx, a, []ChunkInsert{
		{ID: dup, ChunkIndex: 0, ChunkText: "x"},
		{ID: dup, ChunkIndex: 1, ChunkText: "y"},
	})
	if err == nil || !strings.Contains(err.Error(), "insert chunk") {
		t.Fatalf("duplicate chunk ids = %v, want insert chunk error", err)
	}
	if chunks, _ := store.LoadChunksForItem(ctx, a); len(chunks) != 2 {
		t.Errorf("chunks after failed replace = %d, want original 2 (rolled back)", len(chunks))
	}
	// Removing an item cascades to its chunks.
	if err := store.DeleteItem(ctx, a); err != nil {
		t.Fatal(err)
	}
	if chunks, _ := store.LoadChunksForItem(ctx, a); len(chunks) != 0 {
		t.Errorf("chunks after item delete = %d, want 0", len(chunks))
	}
}

func TestKnowledgeCreateItemConflictAndClosedPool(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewKnowledge(newTestPool(t))
	it := KnowledgeItem{ID: uuid.NewString(), Category: "c", Title: "t", FilePath: "p.md", Content: "x", ContentHash: "h"}
	if err := store.CreateItem(ctx, it); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateItem(ctx, it); err == nil || !strings.Contains(err.Error(), "insert knowledge item") {
		t.Errorf("duplicate id = %v", err)
	}

	closed := NewKnowledge(closedPoolForStoreCov(t))
	errs := map[string]error{}
	errs["CreateItem"] = closed.CreateItem(ctx, it)
	_, _, errs["Upsert"] = closed.UpsertItemByPath(ctx, it)
	_, _, errs["UpsertFetched"] = closed.UpsertFetchedItem(ctx, KnowledgeItem{SourceURL: "https://example.test/x"})
	_, errs["GetItem"] = closed.GetItem(ctx, "x")
	errs["DeleteItem"] = closed.DeleteItem(ctx, "x")
	_, errs["Unindexed"] = closed.UnindexedItemIDs(ctx)
	_, _, errs["ListItems"] = closed.ListItems(ctx, "", 0, 0, false)
	_, errs["Categories"] = closed.GetCategories(ctx)
	errs["ReplaceChunks"] = closed.ReplaceChunks(ctx, "x", nil)
	_, errs["LoadChunks"] = closed.LoadChunksForItem(ctx, "x")
	_, errs["VectorSearch"] = closed.VectorSearch(ctx, []float32{1}, "", 1)
	for name, err := range errs {
		if err == nil || errors.Is(err, ErrNotFound) {
			t.Errorf("%s on closed pool = %v, want a wrapped query error", name, err)
		}
	}
}
