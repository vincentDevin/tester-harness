package postgres

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// TestKnowledgeUpsertFetchedItem pins the fetched-page path: insert keyed on
// source_url, unchanged re-pull, content change updating the same row, and the
// filesystem path staying independent.
func TestKnowledgeUpsertFetchedItem(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewKnowledge(newTestPool(t))

	if _, _, err := store.UpsertFetchedItem(ctx, KnowledgeItem{ID: uuid.NewString()}); err == nil || !strings.Contains(err.Error(), "source_url required") {
		t.Errorf("missing source_url = %v", err)
	}
	if _, _, err := store.UpsertFetchedItem(ctx, KnowledgeItem{SourceURL: "https://example.test/a"}); err == nil || !strings.Contains(err.Error(), "id required") {
		t.Errorf("new item without id = %v", err)
	}

	fetched := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	id := uuid.NewString()
	created, changed, err := store.UpsertFetchedItem(ctx, KnowledgeItem{
		ID: id, Category: "Fetched", Title: "Advisory", Content: "body v1", ContentHash: "h1",
		Source: "doc-a", SourceURL: "https://example.test/a", FetchedAt: fetched,
	})
	if err != nil || !changed || created.ID != id || created.FetchedAt.IsZero() {
		t.Fatalf("create = %+v, %v, %v", created, changed, err)
	}
	got, err := store.GetItem(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if got.Source != "doc-a" || got.SourceURL != "https://example.test/a" || !got.FetchedAt.Equal(fetched) || got.FilePath != "" {
		t.Errorf("stored fetched item = %+v", got)
	}

	// An identical re-pull reports unchanged and keeps the original row even
	// when a fresh id, title or fetched time is offered.
	same, changed, err := store.UpsertFetchedItem(ctx, KnowledgeItem{
		ID: uuid.NewString(), Category: "Fetched", Title: "Different", Content: "body v1", ContentHash: "h1",
		Source: "doc-a", SourceURL: "https://example.test/a", FetchedAt: fetched.Add(time.Hour),
	})
	if err != nil || changed || same.ID != id || same.Content != "body v1" {
		t.Fatalf("unchanged = %+v, %v, %v", same, changed, err)
	}

	// A changed page updates the same row in place.
	later := fetched.Add(2 * time.Hour)
	upd, changed, err := store.UpsertFetchedItem(ctx, KnowledgeItem{
		ID: uuid.NewString(), Category: "Fetched", Title: "Advisory v2", Content: "body v2", ContentHash: "h2",
		Source: "doc-a", SourceURL: "https://example.test/a", FetchedAt: later,
	})
	if err != nil || !changed || upd.ID != id {
		t.Fatalf("changed = %+v, %v, %v", upd, changed, err)
	}
	got, _ = store.GetItem(ctx, id)
	if got.Content != "body v2" || got.ContentHash != "h2" || got.Title != "Advisory v2" || !got.FetchedAt.Equal(later) {
		t.Errorf("updated fetched item = %+v", got)
	}
	if got.UpdatedAt.Before(got.CreatedAt) {
		t.Errorf("UpdatedAt %v before CreatedAt %v", got.UpdatedAt, got.CreatedAt)
	}

	// A different URL is a different row; the first URL still has one row.
	other, changed, err := store.UpsertFetchedItem(ctx, KnowledgeItem{
		ID: uuid.NewString(), Category: "Fetched", Title: "Other", Content: "other body", ContentHash: "h3",
		Source: "doc-a", SourceURL: "https://example.test/b", FetchedAt: fetched,
	})
	if err != nil || !changed || other.ID == id {
		t.Fatalf("second url = %+v, %v, %v", other, changed, err)
	}
	var rows int
	if err := store.pool.QueryRow(ctx, `SELECT count(*) FROM harness.knowledge_items WHERE source_url = $1`, "https://example.test/a").Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 1 {
		t.Errorf("source_url rows = %d, want one", rows)
	}

	// Filesystem items keep their own identity and carry no fetched fields.
	fileID := uuid.NewString()
	if err := store.CreateItem(ctx, KnowledgeItem{ID: fileID, Category: "web", Title: "file", FilePath: "web/x.md", Content: "c", ContentHash: "hf"}); err != nil {
		t.Fatal(err)
	}
	fileItem, err := store.GetItem(ctx, fileID)
	if err != nil || fileItem.SourceURL != "" || !fileItem.FetchedAt.IsZero() || fileItem.FilePath != "web/x.md" {
		t.Errorf("file item = %+v, %v; want no fetched provenance", fileItem, err)
	}
	items, total, err := store.ListItems(ctx, "", 0, 0, false)
	if err != nil || total != 3 || len(items) != 3 {
		t.Fatalf("ListItems = %d/%d, %v; want the two fetched rows and the file", len(items), total, err)
	}
	for _, it := range items {
		if it.ID == fileID && (it.SourceURL != "" || !it.FetchedAt.IsZero()) {
			t.Errorf("listed file item = %+v", it)
		}
	}
}

func TestKnowledgeVectorSearchCarriesSourceURL(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewKnowledge(newTestPool(t))

	item, _, err := store.UpsertFetchedItem(ctx, KnowledgeItem{
		ID: uuid.NewString(), Category: "Fetched", Title: "Advisory", Content: "body", ContentHash: "h1",
		Source: "doc-a", SourceURL: "https://example.test/page", FetchedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ReplaceChunks(ctx, item.ID, []ChunkInsert{
		{ID: uuid.NewString(), ChunkIndex: 0, ChunkText: "body", Embedding: unitVec(0)},
	}); err != nil {
		t.Fatal(err)
	}

	hits, err := store.VectorSearch(ctx, unitVec(0), "", 3)
	if err != nil || len(hits) != 1 {
		t.Fatalf("VectorSearch = %+v, %v", hits, err)
	}
	if hits[0].SourceURL != "https://example.test/page" || hits[0].Source != "doc-a" {
		t.Errorf("hit = %+v, want the item's provenance", hits[0])
	}
}
