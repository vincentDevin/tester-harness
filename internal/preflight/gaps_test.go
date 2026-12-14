package preflight

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tester-harness/internal/sandbox"
)

func TestVectorCheck(t *testing.T) {
	if c := vectorCheck(true, nil); c.Status != StatusOK {
		t.Errorf("pgvector available = %+v", c)
	}
	if c := vectorCheck(false, nil); c.Status != StatusWarn || !strings.Contains(c.Detail, "unavailable") {
		t.Errorf("pgvector missing = %+v", c)
	}
	c := vectorCheck(false, errors.New("permission denied for pg_available_extensions"))
	if c.Status != StatusWarn || !strings.Contains(c.Detail, "could not be checked") || strings.Contains(c.Detail, "pgvector available") {
		t.Errorf("failed lookup = %+v, want a warning that it could not be checked", c)
	}
}

func TestCheckSandboxLocalTransport(t *testing.T) {
	t.Setenv("SANDBOX_ALLOW_LOCAL", "")
	local := sandbox.Config{Enabled: true, Transport: sandbox.TransportLocal}
	checks := checkSandbox(context.Background(), local)
	if len(checks) != 1 || checks[0].Name != "sandbox" || checks[0].Status != StatusFail || !strings.Contains(checks[0].Detail, "transport: local") {
		t.Fatalf("enabled with transport: local = %+v, want the local-execution failure, not a Docker check", checks)
	}
	local.AllowLocal = true
	if checks := checkSandbox(context.Background(), local); len(checks) != 1 || checks[0].Status != StatusWarn || !strings.Contains(checks[0].Detail, "ALLOWED") {
		t.Errorf("transport: local with allow_local = %+v, want a warning", checks)
	}
	if checks := checkSandbox(context.Background(), sandbox.Config{}); len(checks) != 1 || !strings.HasPrefix(checks[0].Detail, "disabled") {
		t.Errorf("disabled sandbox = %+v", checks)
	}
}

func TestRunReportsSkippedConfigFiles(t *testing.T) {
	t.Setenv("DATABASE_DSN", "")
	t.Setenv("EVIDENCE_DIR", t.TempDir())
	t.Setenv("HARNESS_REQUIRE_UNPRIVILEGED", "")
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "tools"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tools", "broken.yaml"), []byte("name: [unclosed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("security:\n  tools_dir: tools\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range Run(context.Background(), cfgPath).Checks {
		if c.Name == "config-files" {
			if c.Status != StatusWarn || !strings.Contains(c.Detail, "broken.yaml") {
				t.Errorf("config-files = %+v", c)
			}
			return
		}
	}
	t.Error("a skipped tool file was not reported")
}
