package knowledge

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.uber.org/zap"
)

func TestSyncPrunesMissingFilesAndDropsStaleChunks(t *testing.T) {
	t.Parallel()
	store, _ := newStore(t)
	ctx := context.Background()
	base := t.TempDir()
	keep, gone := filepath.Join(base, "web", "keep.md"), filepath.Join(base, "web", "gone.md")
	writeFile(t, keep, "# Keep\nstays")
	writeFile(t, gone, "# Gone\ngoes away")

	emb := embedServer(t, func(string) []float64 { return vec64(unitVec(0.9)) })
	idx := NewIndexer(store, emb, zap.NewNop())
	m := NewManager(store, base, zap.NewNop())

	res, err := Sync(ctx, m, idx)
	if err != nil || res.Changed != 2 || res.Indexed != 2 || res.Removed != 0 {
		t.Fatalf("first sync = %+v, %v", res, err)
	}

	if err := os.Remove(gone); err != nil {
		t.Fatal(err)
	}
	writeFile(t, keep, "# Keep\nedited content")
	res, err = Sync(ctx, m, idx)
	if err != nil || res.Changed != 1 || res.Removed != 1 || res.Indexed != 1 {
		t.Fatalf("second sync = %+v, %v", res, err)
	}
	items, total, err := store.ListItems(ctx, "", 0, 0, true)
	if err != nil || total != 1 || items[0].FilePath != keep || !strings.Contains(items[0].Content, "edited") {
		t.Fatalf("items after prune = %v (total %d), %v", items, total, err)
	}
	chunks, _ := store.LoadChunksForItem(ctx, items[0].ID)
	if len(chunks) == 0 || !strings.Contains(chunks[0].ChunkText, "edited") {
		t.Errorf("chunks were not rebuilt from the edited file: %+v", chunks)
	}
}

func TestSyncErrors(t *testing.T) {
	t.Parallel()
	store, pool := newStore(t)

	if _, err := Sync(context.Background(), NewManager(store, "", zap.NewNop()), nil); err == nil || !strings.Contains(err.Error(), "scan knowledge base") {
		t.Errorf("unconfigured path err = %v", err)
	}

	base := t.TempDir()
	writeFile(t, filepath.Join(base, "a.md"), "body")
	m := NewManager(store, base, zap.NewNop())
	emb := embedServer(t, func(string) []float64 { return vec64(unitVec(0.9)) })
	idx := NewIndexer(store, emb, zap.NewNop())

	// Cancelled before indexing: the pass stops with the context error.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Sync(ctx, m, idx); err == nil {
		t.Error("cancelled context should stop the pass")
	}

	pool.Close()
	if _, err := Sync(context.Background(), m, idx); err == nil {
		t.Error("closed pool should fail the pass")
	}
}

func TestSyncStopsWhenContextEndsDuringIndexing(t *testing.T) {
	t.Parallel()
	store, _ := newStore(t)
	base := t.TempDir()
	writeFile(t, filepath.Join(base, "a.md"), "body")
	m := NewManager(store, base, zap.NewNop())
	if _, err := Sync(context.Background(), m, nil); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	emb := embedServer(t, func(string) []float64 {
		cancel() // the request completes, but the pass is over
		return nil
	})
	res, err := Sync(ctx, m, NewIndexer(store, emb, zap.NewNop()))
	if err == nil || res.Failed != 0 || res.Indexed != 0 {
		t.Errorf("res = %+v, err = %v; want the context error, not a counted failure", res, err)
	}
}
