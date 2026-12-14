package builtin

import (
	"context"
	"testing"
	"time"

	"tester-harness/internal/events"
	"tester-harness/internal/mcp"
)

func TestEnvIntAndDuration(t *testing.T) {
	t.Setenv("HARNESS_COV_INT", "42")
	if got := envInt("HARNESS_COV_INT", 7); got != 42 {
		t.Errorf("envInt(set) = %d, want 42", got)
	}
	t.Setenv("HARNESS_COV_INT", "not-a-number")
	if got := envInt("HARNESS_COV_INT", 7); got != 7 {
		t.Errorf("envInt(invalid) = %d, want default 7", got)
	}
	if got := envInt("HARNESS_COV_INT_UNSET", 9); got != 9 {
		t.Errorf("envInt(unset) = %d, want 9", got)
	}

	t.Setenv("HARNESS_COV_DUR", "90s")
	if got := envDuration("HARNESS_COV_DUR", time.Second); got != 90*time.Second {
		t.Errorf("envDuration(set) = %v", got)
	}
	t.Setenv("HARNESS_COV_DUR", "soon")
	if got := envDuration("HARNESS_COV_DUR", time.Second); got != time.Second {
		t.Errorf("envDuration(invalid) = %v, want default", got)
	}
	if got := envDuration("HARNESS_COV_DUR_UNSET", time.Minute); got != time.Minute {
		t.Errorf("envDuration(unset) = %v", got)
	}
}

func TestSourceFromContext(t *testing.T) {
	t.Parallel()
	if src, id := sourceFromContext(context.Background()); src != events.SourceAgent || id != "" {
		t.Errorf("bare ctx = (%q, %q)", src, id)
	}
	ctx := mcp.WithConnection(context.Background(), &mcp.Connection{ID: "conn-1"})
	if src, id := sourceFromContext(ctx); src != events.SourceMCPExternal || id != "conn-1" {
		t.Errorf("connection ctx = (%q, %q)", src, id)
	}
}

func TestFindingFingerprintNormalises(t *testing.T) {
	t.Parallel()
	a := findingFingerprint(" SQL Injection ", "App.Example.com", "SQLI")
	b := findingFingerprint("sql injection", "app.example.com ", "sqli")
	if a != b || len(a) != 64 {
		t.Errorf("fingerprints differ or malformed: %q vs %q", a, b)
	}
	if a == findingFingerprint("sql injection", "app.example.com", "xss") {
		t.Error("different vuln types must not collide")
	}
}
