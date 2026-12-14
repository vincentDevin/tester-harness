package knowledge

import (
	"context"
	"path/filepath"
	"testing"

	"go.uber.org/zap"
)

func TestScanTitleStripsExtensionCaseInsensitively(t *testing.T) {
	t.Parallel()
	store, _ := newStore(t)
	base := t.TempDir()
	writeFile(t, filepath.Join(base, "web", "XSS.MD"), "xss notes")
	writeFile(t, filepath.Join(base, "web", "Mixed.Md"), "mixed notes")

	if _, err := NewManager(store, base, zap.NewNop()).ScanKnowledgeBase(); err != nil {
		t.Fatal(err)
	}
	items, _, err := store.ListItems(context.Background(), "web", 0, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, it := range items {
		got[it.Title] = true
	}
	if len(got) != 2 || !got["XSS"] || !got["Mixed"] {
		t.Errorf("titles = %v, want XSS and Mixed", got)
	}
}
