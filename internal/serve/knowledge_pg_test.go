package serve

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"tester-harness/internal/mcp"
	"tester-harness/internal/testkit/pgtest"
)

// fakeEmbeddings serves an OpenAI-compatible embeddings endpoint that maps
// text to a one-hot vector by topic keyword and counts the requests it gets.
func fakeEmbeddings(t *testing.T, calls *atomic.Int64) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Input []string `json:"input"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.Input) != 1 {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		calls.Add(1)
		vec := make([]float64, 768)
		switch text := strings.ToLower(req.Input[0]); {
		case strings.Contains(text, "kerberoast"):
			vec[0] = 1
		case strings.Contains(text, "injection"):
			vec[1] = 1
		default:
			vec[2] = 1
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]any{{"embedding": vec, "index": 0}}})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func callText(t *testing.T, h *Harness, tool string, args map[string]any) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	res, _, err := h.Server.CallTool(ctx, tool, args)
	if err != nil || res == nil || res.IsError || len(res.Content) == 0 {
		t.Fatalf("%s: res=%+v err=%v", tool, res, err)
	}
	return res.Content[0].Text
}

// TestSetupSyncsKnowledgeBase checks that Setup indexes the knowledge base
// directory in the background, that a restart with unchanged files embeds
// nothing, and that changed files are re-embedded and deleted ones removed.
func TestSetupSyncsKnowledgeBase(t *testing.T) {
	t.Parallel()
	dsn := pgtest.Acquire(t)
	var calls atomic.Int64
	emb := fakeEmbeddings(t, &calls)

	base := t.TempDir()
	kerberoast := filepath.Join(base, "active-directory", "kerberoasting.md")
	sqli := filepath.Join(base, "web-apps", "sqli.md")
	writeFile(t, kerberoast, "# Kerberoasting\n\nRequest service tickets for SPN accounts and crack them offline.\n")
	writeFile(t, sqli, "# SQL injection\n\nUnsanitised input reaches a database query.\n")

	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	writeFile(t, cfgPath, fmt.Sprintf(
		"database:\n  dsn: %q\nknowledge:\n  enabled: true\n  base_path: %q\n  embedding:\n    model: fake\n    base_url: %q\n    api_key: test-key\n",
		dsn, base, emb.URL))

	start := func() *Harness {
		t.Helper()
		h, err := Setup(context.Background(), cfgPath)
		if err != nil {
			t.Fatalf("Setup: %v", err)
		}
		select {
		case <-h.knowledgeSynced:
		case <-time.After(30 * time.Second):
			h.Close()
			t.Fatal("knowledge sync did not finish")
		}
		return h
	}

	h := start()
	if got := calls.Load(); got != 2 {
		t.Fatalf("first sync made %d embedding calls, want 2 (one chunk per file)", got)
	}
	found := callText(t, h, mcp.ToolSearchKnowledgeBase, map[string]any{"query": "kerberoasting"})
	if !strings.Contains(found, "crack them offline") || strings.Contains(found, "Unsanitised") {
		t.Errorf("search for kerberoasting returned:\n%s", found)
	}
	types := callText(t, h, mcp.ToolListKnowledgeRiskTypes, nil)
	if !strings.Contains(types, "active-directory") || !strings.Contains(types, "web-apps") {
		t.Errorf("risk types = %q, want both categories", types)
	}
	h.Close()

	before := calls.Load()
	start().Close()
	if got := calls.Load(); got != before {
		t.Errorf("restart with unchanged files made %d embedding calls, want 0", got-before)
	}

	if err := os.Remove(sqli); err != nil {
		t.Fatal(err)
	}
	writeFile(t, kerberoast, "# Kerberoasting\n\nRequest TGS tickets and crack them offline with a wordlist.\n")
	h = start()
	t.Cleanup(h.Close)
	if got := calls.Load(); got != before+1 {
		t.Errorf("sync after one edit made %d embedding calls, want 1", got-before)
	}
	if types := callText(t, h, mcp.ToolListKnowledgeRiskTypes, nil); strings.Contains(types, "web-apps") {
		t.Errorf("risk types still list the deleted file's category: %q", types)
	}
	if found := callText(t, h, mcp.ToolSearchKnowledgeBase, map[string]any{"query": "kerberoasting"}); !strings.Contains(found, "wordlist") {
		t.Errorf("search returned stale content:\n%s", found)
	}
}
