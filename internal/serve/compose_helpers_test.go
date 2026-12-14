package serve

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"tester-harness/internal/config"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/egress"
	"tester-harness/internal/events"
	"tester-harness/internal/knowledge"
	"tester-harness/internal/redact"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"
)

func TestBeaconRunnerOnlyReachesDeclaredBoxes(t *testing.T) {
	t.Parallel()
	cfg, state := fakeDocker(t)
	run := beaconRunner(map[string]sandbox.Config{"lab-box": cfg})

	if _, err := run(context.Background(), "other", "true"); err == nil || !strings.Contains(err.Error(), `unknown box "other"`) {
		t.Errorf("undeclared box: err = %v", err)
	}
	if _, err := run(context.Background(), "lab-box", "echo planted"); err != nil {
		t.Fatalf("declared box: %v", err)
	}
	if got := callsMatching(fakeDockerCalls(t, state), "exec --interactive=false shared-sandbox sh -c echo planted"); len(got) != 1 {
		t.Errorf("command not run in the declared box: %q", fakeDockerCalls(t, state))
	}
}

func TestDetectionSource(t *testing.T) {
	t.Parallel()
	var cfg config.Config
	if detectionSource(&cfg, nil) != nil {
		t.Error("no SIEM configured should yield no source")
	}
	cfg.Detection.Wazuh.Enabled = true
	if detectionSource(&cfg, nil) == nil {
		t.Error("an enabled Wazuh integration should yield a source")
	}
}

func TestExecOutputSnippetJoinsTextParts(t *testing.T) {
	t.Parallel()
	exec := &toolapi.ToolExecution{Result: &toolapi.ToolResult{Content: []toolapi.Content{
		{Type: "text", Text: "first"}, {Type: "image"}, {Type: "text", Text: "second"},
	}}}
	if got := execOutputSnippet(exec, redact.New(nil)); got != "first\nsecond" {
		t.Errorf("snippet = %q, want the text parts joined by a newline", got)
	}
}

func TestResolveAdminTokenUnreadableFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir() // a directory where the token file should be
	if _, _, err := ResolveAdminToken("", dir); err == nil || !strings.Contains(err.Error(), "read admin token file") {
		t.Errorf("err = %v, want a read error rather than a silent regenerate", err)
	}
}

func TestSealChainLoopDefaultInterval(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	f := &fakeSealer{}
	done := make(chan struct{})
	go func() { sealChainLoop(ctx, f, 0, zap.NewNop(), nil); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("sealChainLoop ignored a cancelled context")
	}
	if f.numCalls() != 1 {
		t.Errorf("backlog should be sealed once on start, got %d calls", f.numCalls())
	}
}

func TestSharedSandboxImageDefaults(t *testing.T) {
	t.Parallel()
	// No docker binary or container name configured: the defaults are used, and
	// a missing container or binary is reported by name.
	_, err := sharedSandboxImage(context.Background(), sandbox.Config{DockerHost: "unix:///nonexistent"})
	if err == nil || !strings.Contains(err.Error(), "inspect tester-harness-sandbox") {
		t.Errorf("err = %v, want the default container named", err)
	}
}

func TestManagerRejectsEmptyImage(t *testing.T) {
	t.Parallel()
	s, state, _ := testSandboxes(t)
	fakeDockerSet(t, state, "image", "\n")
	if _, err := s.manager(context.Background()); err == nil || !strings.Contains(err.Error(), "need an image") {
		t.Errorf("err = %v, want a missing image error", err)
	}
	if s.built() != nil {
		t.Error("a rejected manager must not be cached")
	}
}

func TestBuildKnowledgeEmbeddingFallbacks(t *testing.T) {
	t.Parallel()
	pool := openPool(t)
	log := zap.NewNop()

	var cfg config.Config
	cfg.Knowledge.Enabled = true
	cfg.Knowledge.BasePath = t.TempDir()
	if r, m, i := buildKnowledge(&cfg, nil, nil, log); r != nil || m != nil || i != nil {
		t.Error("no database: knowledge should be unavailable")
	}
	r, m, i := buildKnowledge(&cfg, pool, nil, log)
	if r == nil || m == nil || i != nil {
		t.Errorf("no embedding key: want retriever and manager but no indexer, got %v %v %v", r, m, i)
	}

	cfg.OpenAI.APIKey = "test-key"
	cfg.OpenAI.BaseURL = "https://embeddings.example.com/v1"
	if _, _, i := buildKnowledge(&cfg, pool, nil, log); i == nil {
		t.Error("the OpenAI key should be reused for embeddings")
	}
	if cfg.Knowledge.Embedding.APIKey != "test-key" || cfg.Knowledge.Embedding.BaseURL != "https://embeddings.example.com/v1" {
		t.Errorf("embedding config = %+v, want the OpenAI key and base URL", cfg.Knowledge.Embedding)
	}
}

func TestSyncKnowledgeReportsFailure(t *testing.T) {
	t.Parallel()
	pool := openPool(t)
	file := filepath.Join(t.TempDir(), "kb")
	if err := os.WriteFile(file, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	core, logs := observer.New(zap.InfoLevel)
	m := knowledge.NewManager(pgdb.NewKnowledge(pool), file, zap.NewNop())
	// A failure is logged, not fatal.
	syncKnowledge(context.Background(), m, nil, zap.New(core))
	if logs.FilterMessage("knowledge: sync incomplete").Len() != 1 {
		t.Errorf("a failed sync should warn: %v", logs.All())
	}
}

func TestLoadCatalogueStoreFailure(t *testing.T) {
	t.Parallel()
	pool := openPool(t)
	store := pgdb.NewExploitCatalogue(pool)
	pool.Close()
	if err := loadCatalogue(context.Background(), catalogueVersion("v1", "exploit/a"), store, zap.NewNop()); err == nil {
		t.Error("a store that cannot be read should fail the import")
	}
}

func TestEgressDeniedEvent(t *testing.T) {
	t.Parallel()
	ev := egressDeniedEvent(egress.Denial{Policy: egress.Feed, Host: "evil.example.com", Address: "10.0.0.1", Reason: "private or loopback address"})
	if ev.Type != events.TypeEgressDenied || ev.Source != events.SourceSystem || ev.Status != "denied" ||
		!strings.Contains(ev.Title, "feed policy") || !strings.Contains(ev.Title, "evil.example.com") ||
		ev.Payload["address"] != "10.0.0.1" || ev.Payload["reason"] != "private or loopback address" || ev.Payload["policy"] != "feed" {
		t.Errorf("event = %+v", ev)
	}
}
