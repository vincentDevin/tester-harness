package execgate

import (
	"testing"

	"tester-harness/internal/roe"
	"tester-harness/internal/sandbox"
)

func TestH2SmuggleArgvHighRiskAndRoEClass(t *testing.T) {
	e := setupTestExecutor(t)
	tool := loadH2Tool(t, "h2-smuggle")
	if tool.RequiresRoEClass != roe.ClassRequestSmuggling {
		t.Fatalf("h2-smuggle requires_roe_class = %q, want %q", tool.RequiresRoEClass, roe.ClassRequestSmuggling)
	}
	argv := e.buildCommandArgs(tool.Name, tool, map[string]any{
		"target": "198.51.100.10:443", "technique": "h2-crlf-injection", "plaintext": true, "timeout": 20,
	})
	want := "smuggle|-technique|h2-crlf-injection|-plaintext|-timeout|20|198.51.100.10:443"
	if got := joinArgv(argv); got != want {
		t.Fatalf("smuggle argv = %q, want %q", got, want)
	}
	if !sandbox.IsHighRiskTool(tool.Name) {
		t.Fatal("h2-smuggle must be high-risk")
	}
	if err := (sandbox.Scope{CIDRs: []string{"198.51.100.0/24"}}).Allow(argv); err != nil {
		t.Fatalf("in-scope target refused: %v", err)
	}
	if err := (sandbox.Scope{CIDRs: []string{"203.0.113.0/24"}}).Allow(argv); err == nil {
		t.Fatal("out-of-scope target passed scope gate")
	}
}
