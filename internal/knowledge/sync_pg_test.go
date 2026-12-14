package knowledge

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"tester-harness/internal/config"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/testkit/pgtest"

	"go.uber.org/zap"
)

// TestSyncRetriesUnindexedItems checks that items are loaded without an
// indexer, that a pass whose embeddings keep failing stops early and leaves
// the items unindexed, and that the next pass indexes them.
func TestSyncRetriesUnindexedItems(t *testing.T) {
	t.Parallel()
	dsn := pgtest.Acquire(t)
	ctx := context.Background()
	pool, err := pgdb.New(ctx, dsn, zap.NewNop())
	if err != nil {
		t.Fatalf("postgres.New: %v", err)
	}
	t.Cleanup(pool.Close)
	store := pgdb.NewKnowledge(pool)

	base := t.TempDir()
	for i := range 4 {
		path := filepath.Join(base, "notes", fmt.Sprintf("doc%d.md", i))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(fmt.Sprintf("# Doc %d\n\nBody %d.\n", i, i)), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	var failing atomic.Bool
	failing.Store(true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if failing.Load() {
			http.Error(w, `{"error":{"type":"server_error","message":"unavailable"}}`, http.StatusServiceUnavailable)
			return
		}
		vec := make([]float64, 768)
		vec[0] = 1
		_ = json.NewEncoder(w).Encode(EmbeddingResponse{Data: []EmbeddingData{{Embedding: vec}}})
	}))
	t.Cleanup(srv.Close)

	m := NewManager(store, base, zap.NewNop())
	idx := NewIndexer(store, NewEmbedder(&config.KnowledgeConfig{
		Embedding: config.EmbeddingConfig{Model: "fake", BaseURL: srv.URL, APIKey: "k"},
	}, nil, zap.NewNop()), zap.NewNop())

	unindexed := func() int {
		t.Helper()
		ids, err := store.UnindexedItemIDs(ctx)
		if err != nil {
			t.Fatalf("UnindexedItemIDs: %v", err)
		}
		return len(ids)
	}

	res, err := Sync(ctx, m, nil)
	if err != nil || res.Changed != 4 || res.Indexed != 0 {
		t.Fatalf("sync without indexer = %+v, %v; want 4 changed, 0 indexed", res, err)
	}
	if n := unindexed(); n != 4 {
		t.Fatalf("unindexed after load = %d, want 4", n)
	}

	res, err = Sync(ctx, m, idx)
	if err == nil || res.Failed != maxConsecutiveIndexFailures || res.Indexed != 0 {
		t.Fatalf("sync with failing embedder = %+v, %v; want an error after %d failures", res, err, maxConsecutiveIndexFailures)
	}
	if n := unindexed(); n != 4 {
		t.Fatalf("unindexed after failed pass = %d, want 4", n)
	}

	failing.Store(false)
	res, err = Sync(ctx, m, idx)
	if err != nil || res.Changed != 0 || res.Indexed != 4 {
		t.Fatalf("retry sync = %+v, %v; want 0 changed, 4 indexed", res, err)
	}
	if n := unindexed(); n != 0 {
		t.Fatalf("unindexed after retry = %d, want 0", n)
	}
}
