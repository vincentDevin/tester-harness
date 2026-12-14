package preflight

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"tester-harness/internal/sandbox"
)

func TestReportOKAndCounts(t *testing.T) {
	r := Report{Checks: []Check{
		{Name: "a", Status: StatusOK},
		{Name: "b", Status: StatusWarn},
		{Name: "c", Status: StatusOK},
	}}
	if !r.OK() {
		t.Fatal("report with only ok/warn should be OK()")
	}
	ok, warn, fail := r.Counts()
	if ok != 2 || warn != 1 || fail != 0 {
		t.Fatalf("counts = (%d,%d,%d), want (2,1,0)", ok, warn, fail)
	}

	r.Checks = append(r.Checks, Check{Name: "d", Status: StatusFail})
	if r.OK() {
		t.Fatal("report with a failure must not be OK()")
	}
	if _, _, fail := r.Counts(); fail != 1 {
		t.Fatalf("fail count = %d, want 1", fail)
	}
}

func TestReportStringShowsRemedyOnlyForProblems(t *testing.T) {
	r := Report{Checks: []Check{
		{Name: "good", Status: StatusOK, Detail: "fine", Remedy: "should-not-appear"},
		{Name: "bad", Status: StatusFail, Detail: "broken", Remedy: "do-the-fix"},
	}}
	out := r.String()
	if strings.Contains(out, "should-not-appear") {
		t.Error("remedy for an OK check must not be printed")
	}
	if !strings.Contains(out, "do-the-fix") {
		t.Error("remedy for a failing check must be printed")
	}
	if !strings.Contains(out, "1 ok, 0 warning(s), 1 failure(s)") {
		t.Errorf("summary line missing or wrong:\n%s", out)
	}
}

func TestScrubSecrets(t *testing.T) {
	cases := map[string]string{
		"failed to connect postgres://harness:s3cr3t@db:5432/x": "failed to connect postgres://harness:***@db:5432/x",
		"host=db user=harness password=hunter2 sslmode=disable": "host=db user=harness password=*** sslmode=disable",
		"no secrets here": "no secrets here",
	}
	for in, want := range cases {
		if got := scrubSecrets(in); got != want {
			t.Errorf("scrubSecrets(%q) = %q, want %q", in, got, want)
		}
	}
}

// A disabled sandbox means tools would run on the host. That is refused unless
// explicitly allowed, so preflight fails; with the opt-in it warns loudly.
func TestCheckSandboxDisabledFailsUnlessLocalAllowed(t *testing.T) {
	t.Setenv("SANDBOX_ALLOW_LOCAL", "")
	checks := checkSandbox(context.Background(), sandbox.Config{Enabled: false})
	if len(checks) != 1 || checks[0].Status != StatusFail || checks[0].Remedy == "" {
		t.Fatalf("disabled sandbox without the opt-in should yield one FAIL with a remedy, got %+v", checks)
	}
	allowed := checkSandbox(context.Background(), sandbox.Config{Enabled: false, AllowLocal: true})
	if len(allowed) != 1 || allowed[0].Status != StatusWarn || !strings.Contains(allowed[0].Detail, "ALLOWED") {
		t.Fatalf("allowed local execution should warn loudly, got %+v", allowed)
	}
	t.Setenv("SANDBOX_ALLOW_LOCAL", "true")
	if env := checkSandbox(context.Background(), sandbox.Config{Enabled: false}); env[0].Status != StatusWarn {
		t.Fatalf("SANDBOX_ALLOW_LOCAL=true should count as the opt-in, got %+v", env)
	}
}

func TestCheckSSHIncompleteConfigFails(t *testing.T) {
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("ssh client not on PATH; config-completeness path is unreachable here")
	}
	c := checkSSH(sandbox.Config{Enabled: true, Transport: sandbox.TransportSSH, SSHHost: "h"})
	if c.Status != StatusFail {
		t.Fatalf("ssh config missing user/identity/known_hosts should FAIL, got %s: %s", c.Status, c.Detail)
	}
	if !strings.Contains(c.Detail, "ssh_user") {
		t.Errorf("detail should name the missing fields, got %q", c.Detail)
	}
}

func TestCheckEvidenceDirWritable(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("EVIDENCE_DIR", dir)
	c := checkEvidenceDir()
	if c.Status != StatusOK {
		t.Fatalf("writable evidence dir should be OK, got %s: %s", c.Status, c.Detail)
	}
	if _, err := os.Stat(filepath.Join(dir, ".preflight-probe")); !os.IsNotExist(err) {
		t.Error("preflight probe file should be cleaned up")
	}
}

func TestRunNoDSNNoSandbox(t *testing.T) {
	t.Setenv("DATABASE_DSN", "")
	t.Setenv("EVIDENCE_DIR", t.TempDir())
	t.Setenv("SANDBOX_ALLOW_LOCAL", "")

	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	cfg := "" +
		"server:\n  host: 0.0.0.0\n  port: 8080\n" +
		"mcp:\n  enabled: true\n  port: 8081\n" +
		"database:\n  dsn: \"\"\n" +
		"sandbox:\n  enabled: false\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	report := Run(context.Background(), cfgPath)
	byName := map[string]Check{}
	for _, c := range report.Checks {
		byName[c.Name] = c
	}
	if byName["config"].Status != StatusOK {
		t.Errorf("config should load OK, got %+v", byName["config"])
	}
	if byName["database"].Status != StatusFail {
		t.Errorf("empty DSN should FAIL database check, got %+v", byName["database"])
	}
	if byName["sandbox"].Status != StatusFail {
		t.Errorf("disabled sandbox without the local opt-in should FAIL, got %+v", byName["sandbox"])
	}
	if report.OK() {
		t.Error("report with a database failure must not be OK()")
	}
}
