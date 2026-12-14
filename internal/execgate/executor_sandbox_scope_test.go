package execgate

import (
	"context"
	"strings"
	"testing"

	"tester-harness/internal/config"
	"tester-harness/internal/sandbox"
)

// TestSandboxScopeIntersectsAtExecutor is F3's acceptance at the real executor
// gate: the effective authorization for an exec is engagement ∩ sandbox,
// computed centrally in ScopeFromContext and enforced by evaluatePolicy without
// any per-site change. A tool exec is denied when it is inside the engagement
// scope but outside the sandbox's (and vice versa); a sandbox with no scope
// denies everything; and an engagement with no sandbox scope behaves exactly as
// before F3.
func TestSandboxScopeIntersectsAtExecutor(t *testing.T) {
	e, _ := newRejectExecutor(t, []config.ToolConfig{pingerTool(true)})

	binding := sandbox.NewBinding()
	binding.Bind(7, "", "10.0.0.5", sandbox.Scope{CIDRs: []string{"10.0.0.0/8"}})
	base := sandbox.WithBinder(context.Background(), binding)

	rejected := func(t *testing.T, ctx context.Context, target string) bool {
		t.Helper()
		res, err := e.ExecuteTool(ctx, "pinger", map[string]interface{}{"target": target})
		if err != nil {
			t.Fatalf("ExecuteTool(%s) = error %v, want a result", target, err)
		}
		return res.IsError && strings.Contains(res.Content[0].Text, sandbox.RuleOutOfScope)
	}

	// (1) No sandbox config on ctx -> engagement scope alone, unchanged.
	if rejected(t, base, "10.0.5.5") {
		t.Fatal("engagement-only path regressed: an in-scope target was rejected")
	}
	if !rejected(t, base, "192.168.1.1") {
		t.Fatal("engagement-only path regressed: an out-of-scope target was allowed")
	}

	// (2) A nil Config.Scope (shared compose sandbox) is a no-op.
	ctxShared := sandbox.WithConfig(base, sandbox.Config{ContainerName: "shared"})
	if rejected(t, ctxShared, "10.0.5.5") {
		t.Fatal("shared sandbox (nil scope) must not gate an in-engagement target")
	}

	// (3) A narrower sandbox scope: only its own /24 is reachable. In the
	//     engagement AND the sandbox -> allowed; in the engagement but outside
	//     the sandbox -> denied (the intersection, not a union).
	sbx := sandbox.Scope{CIDRs: []string{"10.0.1.0/24"}}
	ctxZoned := sandbox.WithConfig(base, sandbox.Config{ContainerName: "zoned", Scope: &sbx})
	if rejected(t, ctxZoned, "10.0.1.5") {
		t.Fatal("a target in BOTH scopes must be allowed")
	}
	if !rejected(t, ctxZoned, "10.0.5.5") {
		t.Fatal("a target in the engagement but outside the sandbox must be denied")
	}

	// (4) A configured sandbox scope with no allow-list denies EVERYTHING and
	//     never inherits the engagement's scope.
	empty := sandbox.Scope{}
	ctxFailClosed := sandbox.WithConfig(base, sandbox.Config{ContainerName: "new", Scope: &empty})
	if !rejected(t, ctxFailClosed, "10.0.5.5") {
		t.Fatal("a sandbox with no scope must fail closed and deny everything")
	}
}
