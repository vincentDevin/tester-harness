package knowledge

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"go.uber.org/zap"
)

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestScanKnowledgeBase(t *testing.T) {
	t.Parallel()
	store, _ := newStore(t)
	base := filepath.Join(t.TempDir(), "kb") // created by the scan
	m := NewManager(store, base, zap.NewNop())

	// A missing directory is created and yields nothing.
	ids, err := m.ScanKnowledgeBase()
	if err != nil || len(ids) != 0 {
		t.Fatalf("empty scan = %v, %v", ids, err)
	}

	writeFile(t, filepath.Join(base, "top.md"), "# Top\nroot level")
	writeFile(t, filepath.Join(base, "web", "xss.md"), "xss notes")
	writeFile(t, filepath.Join(base, "web", "deep", "sqli.md"), "sqli notes")
	writeFile(t, filepath.Join(base, "web", "ignored.txt"), "not markdown")

	ids, err = m.ScanKnowledgeBase()
	if err != nil || len(ids) != 3 {
		t.Fatalf("first scan = %v, %v; want 3 changed", ids, err)
	}

	ctx := context.Background()
	cats, err := m.GetCategories()
	if err != nil || !reflect.DeepEqual(cats, []string{"Uncategorized", "web"}) {
		t.Errorf("categories = %v, %v", cats, err)
	}
	items, total, err := store.ListItems(ctx, "web", 0, 0, true)
	if err != nil || total != 2 {
		t.Fatalf("web items = %d, %v", total, err)
	}
	titles := map[string]string{}
	for _, it := range items {
		titles[it.Title] = it.Content
	}
	// The sub-directory still maps to its top-level category.
	if titles["sqli"] != "sqli notes" || titles["xss"] != "xss notes" {
		t.Errorf("titles = %v", titles)
	}

	// Unchanged content is not re-queued; edited content is.
	ids, err = m.ScanKnowledgeBase()
	if err != nil || len(ids) != 0 {
		t.Errorf("rescan = %v, %v; want none", ids, err)
	}
	writeFile(t, filepath.Join(base, "top.md"), "# Top\nedited")
	ids, err = m.ScanKnowledgeBase()
	if err != nil || len(ids) != 1 {
		t.Errorf("after edit = %v, %v; want 1", ids, err)
	}
}

func TestScanKnowledgeBaseErrors(t *testing.T) {
	t.Parallel()
	store, pool := newStore(t)

	if _, err := NewManager(store, "", zap.NewNop()).ScanKnowledgeBase(); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Errorf("empty path err = %v", err)
	}

	file := filepath.Join(t.TempDir(), "afile")
	writeFile(t, file, "x")
	if _, err := NewManager(store, file, zap.NewNop()).ScanKnowledgeBase(); err == nil {
		t.Error("a regular file as base path should fail")
	}

	base := t.TempDir()
	writeFile(t, filepath.Join(base, "a.md"), "body")
	pool.Close()
	if _, err := NewManager(store, base, zap.NewNop()).ScanKnowledgeBase(); err == nil || !strings.Contains(err.Error(), "upsert") {
		t.Errorf("closed pool err = %v", err)
	}
}
