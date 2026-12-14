package execgate

import (
	"testing"

	"tester-harness/internal/sandbox"
)

func TestH2ResilienceArgvScopeApprovalAndBounds(t *testing.T) {
	e := setupTestExecutor(t)
	tool := loadH2Tool(t, "h2-resilience")
	args := map[string]any{
		"target": "198.51.100.10:443", "class": "rapid-reset", "count": 100,
		"plaintext": true, "timeout": 20,
	}
	argv := e.buildCommandArgs(tool.Name, tool, args)
	want := "resilience|-class|rapid-reset|-count|100|-plaintext|-timeout|20|198.51.100.10:443"
	if got := joinArgv(argv); got != want {
		t.Fatalf("resilience argv = %q, want %q", got, want)
	}
	if !sandbox.IsHighRiskTool(tool.Name) {
		t.Fatal("h2-resilience must be high-risk")
	}
	scope := sandbox.Scope{CIDRs: []string{"198.51.100.0/24"}, RequireApproval: &sandbox.ApprovalRules{HighRisk: true}}
	if err := scope.Allow(argv); err != nil {
		t.Fatalf("in-scope target refused: %v", err)
	}
	if decision := scope.NeedsApproval(sandbox.Request{Tool: tool.Name, Argv: argv}); !decision.RequiresApproval {
		t.Fatalf("high-risk resilience was not held for approval: %+v", decision)
	}
	if err := (sandbox.Scope{CIDRs: []string{"203.0.113.0/24"}}).Allow(argv); err == nil {
		t.Fatal("out-of-scope target passed scope gate")
	}
	for name, bad := range map[string]map[string]any{
		"count too high":   {"count": 513},
		"timeout too long": {"timeout": 301},
	} {
		if err := paramBounds(tool, bad); err == nil {
			t.Errorf("%s passed parameter bounds", name)
		}
	}
}
