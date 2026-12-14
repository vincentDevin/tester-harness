package sandbox

import (
	"context"
	"testing"
	"time"
)

// F3 — effective authorization is engagement ∩ sandbox. These assert the
// intersection is MOST-RESTRICTIVE in every clause and can never widen.

func req(target string) Request {
	return Request{Tool: "nmap", Argv: []string{target}, At: time.Now()}
}

func mustAllow(t *testing.T, s Scope, target string) {
	t.Helper()
	if d := s.Evaluate(req(target)); !d.Allowed {
		t.Fatalf("target %s: expected ALLOW, got deny (%s: %s)", target, d.Rule, d.Reason)
	}
}

func mustDeny(t *testing.T, s Scope, target string) {
	t.Helper()
	if d := s.Evaluate(req(target)); d.Allowed {
		t.Fatalf("target %s: expected DENY, got allow", target)
	}
}

func TestIntersect_AllowListIsAnded_BothDirections(t *testing.T) {
	eng := Scope{CIDRs: []string{"10.0.0.0/8"}}
	sbx := Scope{CIDRs: []string{"10.0.1.0/24"}}
	eff := eng.intersect(sbx)

	// In BOTH allow-lists -> allowed.
	mustAllow(t, eff, "10.0.1.5")
	// In engagement, outside sandbox -> denied (this is the intersection, not a
	// union: concatenating the two lists would have let this through).
	mustDeny(t, eff, "10.0.2.5")
	// Outside engagement, inside sandbox -> denied (the other direction).
	eff2 := Scope{CIDRs: []string{"10.0.1.0/24"}}.intersect(Scope{CIDRs: []string{"10.0.0.0/8"}})
	mustDeny(t, eff2, "10.0.2.5")
	mustAllow(t, eff2, "10.0.1.5")
	// Outside both -> denied.
	mustDeny(t, eff, "192.168.1.1")
}

func TestIntersect_EngagementUnrestrictedTakesSandbox(t *testing.T) {
	// An empty engagement allow-list means "no restriction"; the effective
	// allow-list is then exactly the sandbox's.
	eff := Scope{}.intersect(Scope{CIDRs: []string{"10.0.1.0/24"}})
	mustAllow(t, eff, "10.0.1.5")
	mustDeny(t, eff, "10.0.2.5")
}

func TestIntersect_NoSandboxAllowListFailsClosed(t *testing.T) {
	// A configured sandbox scope with NO allow-list denies everything — it never
	// inherits the engagement's scope wholesale.
	eff := Scope{CIDRs: []string{"10.0.0.0/8"}}.intersect(Scope{})
	mustDeny(t, eff, "10.0.1.5")
	mustDeny(t, eff, "anything.example.com")

	// Even with a policy but no allow-list, still deny-all.
	withPolicy := Scope{ForbiddenTools: []string{"sqlmap"}}
	eff2 := Scope{CIDRs: []string{"10.0.0.0/8"}}.intersect(withPolicy)
	mustDeny(t, eff2, "10.0.1.5")

	// And it must NOT be short-circuited away as "no policy".
	if !eff.HasPolicy() {
		t.Fatal("an intersected scope must report HasPolicy so the gate does not skip it")
	}
}

func TestIntersect_DenyIsUnioned(t *testing.T) {
	eng := Scope{CIDRs: []string{"10.0.0.0/8"}, Deny: &Targets{CIDRs: []string{"10.0.5.0/24"}}}
	sbx := Scope{CIDRs: []string{"10.0.0.0/8"}, Deny: &Targets{CIDRs: []string{"10.0.6.0/24"}}}
	eff := eng.intersect(sbx)
	mustAllow(t, eff, "10.0.1.1")
	mustDeny(t, eff, "10.0.5.1") // denied by engagement
	mustDeny(t, eff, "10.0.6.1") // denied by sandbox
}

func TestIntersect_ForbiddenToolsUnioned(t *testing.T) {
	eng := Scope{CIDRs: []string{"10.0.0.0/8"}, ForbiddenTools: []string{"hydra"}}
	sbx := Scope{CIDRs: []string{"10.0.0.0/8"}, ForbiddenTools: []string{"sqlmap"}}
	eff := eng.intersect(sbx)
	if d := eff.Evaluate(Request{Tool: "sqlmap", Argv: []string{"10.0.1.1"}, At: time.Now()}); d.Allowed {
		t.Fatal("a tool forbidden by the sandbox must be denied through the intersection")
	}
	if d := eff.Evaluate(Request{Tool: "hydra", Argv: []string{"10.0.1.1"}, At: time.Now()}); d.Allowed {
		t.Fatal("a tool forbidden by the engagement must still be denied")
	}
}

func TestIntersect_MalformedSandboxDenyFailsClosed(t *testing.T) {
	eng := Scope{CIDRs: []string{"10.0.0.0/8"}}
	sbx := Scope{CIDRs: []string{"10.0.0.0/8"}, Deny: &Targets{CIDRs: []string{"not-a-cidr"}}}
	eff := eng.intersect(sbx)
	// A malformed sandbox deny fails closed exactly as an engagement one does.
	mustDeny(t, eff, "10.0.1.1")
}

func TestIntersect_MalformedSandboxWindowFailsClosed(t *testing.T) {
	eng := Scope{CIDRs: []string{"10.0.0.0/8"}}
	sbx := Scope{CIDRs: []string{"10.0.0.0/8"}, Windows: []Window{{Start: "99:99", End: "10:00"}}}
	eff := eng.intersect(sbx)
	if d := eff.Evaluate(req("10.0.1.1")); d.Allowed {
		t.Fatal("a malformed sandbox window must fail closed")
	}
}

func TestIntersect_WindowsAreAnded(t *testing.T) {
	// Engagement permits 00:00-23:59 (all day); sandbox permits only a window
	// that does NOT contain 'at'. The intersection must deny.
	at := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	eng := Scope{CIDRs: []string{"10.0.0.0/8"}, Windows: []Window{{Start: "00:00", End: "23:59"}}}
	sbx := Scope{CIDRs: []string{"10.0.0.0/8"}, Windows: []Window{{Start: "01:00", End: "02:00"}}}
	eff := eng.intersect(sbx)
	if d := eff.Evaluate(Request{Tool: "nmap", Argv: []string{"10.0.1.1"}, At: at}); d.Allowed {
		t.Fatal("outside the sandbox window, the intersection must deny even when the engagement window is open")
	}
	// Inside both windows -> allowed.
	atOK := time.Date(2026, 1, 1, 1, 30, 0, 0, time.UTC)
	if d := eff.Evaluate(Request{Tool: "nmap", Argv: []string{"10.0.1.1"}, At: atOK}); !d.Allowed {
		t.Fatalf("inside both windows should allow, got %s: %s", d.Rule, d.Reason)
	}
}

func TestIntersect_DryRunIsOred(t *testing.T) {
	if eff := (Scope{}).intersect(Scope{DryRun: true}); !eff.DryRun {
		t.Fatal("a plan-only sandbox must make the effective scope plan-only")
	}
	if eff := (Scope{DryRun: true}).intersect(Scope{CIDRs: []string{"0.0.0.0/0"}}); !eff.DryRun {
		t.Fatal("a plan-only engagement must stay plan-only")
	}
}

func TestIntersect_RateLimitsAreMinMerged(t *testing.T) {
	eng := Scope{RateLimits: &RateLimits{PerMinute: 100, PerTool: map[string]int{"nmap": 30}}}
	sbx := Scope{CIDRs: []string{"0.0.0.0/0"}, RateLimits: &RateLimits{PerMinute: 10, PerTool: map[string]int{"nmap": 60, "sqlmap": 5}}}
	eff := eng.intersect(sbx)
	if eff.RateLimits.PerMinute != 10 {
		t.Errorf("PerMinute = %d, want 10 (tighter cap wins)", eff.RateLimits.PerMinute)
	}
	if eff.RateLimits.PerTool["nmap"] != 30 {
		t.Errorf("PerTool[nmap] = %d, want 30 (min of 30,60)", eff.RateLimits.PerTool["nmap"])
	}
	if eff.RateLimits.PerTool["sqlmap"] != 5 {
		t.Errorf("PerTool[sqlmap] = %d, want 5", eff.RateLimits.PerTool["sqlmap"])
	}
}

func TestMinCap_ZeroMeansUnlimited(t *testing.T) {
	cases := []struct{ a, b, want int }{
		{0, 0, 0}, {0, 5, 5}, {5, 0, 5}, {3, 7, 3}, {7, 3, 3},
	}
	for _, c := range cases {
		if got := minCap(c.a, c.b); got != c.want {
			t.Errorf("minCap(%d,%d) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestIntersect_ApprovalIsUnioned(t *testing.T) {
	eng := Scope{CIDRs: []string{"10.0.0.0/8"}}
	sbx := Scope{CIDRs: []string{"10.0.0.0/8"}, RequireApproval: &ApprovalRules{Tools: []string{"nmap"}}}
	eff := eng.intersect(sbx)
	if d := eff.NeedsApproval(req("10.0.1.1")); !d.RequiresApproval {
		t.Fatal("a tool the sandbox gates for approval must require approval through the intersection")
	}
}

func TestBoundedHop_OnlyWhenExplicit_AndStillClamped(t *testing.T) {
	// Sandbox reaches its own subnet plus one sanctioned hop target.
	hop := "10.0.9.9"
	sbxNoHop := Scope{CIDRs: []string{"10.0.1.0/24"}}
	sbxHop := Scope{CIDRs: []string{"10.0.1.0/24"}, BoundedHop: &Targets{CIDRs: []string{hop + "/32"}}}

	eng := Scope{CIDRs: []string{"10.0.0.0/8"}} // hop target is within engagement

	// Without the explicit hop, the target is out of the sandbox's scope.
	mustDeny(t, eng.intersect(sbxNoHop), hop)
	// With the explicit hop, it is permitted (still inside engagement).
	mustAllow(t, eng.intersect(sbxHop), hop)

	// The hop is STILL clamped by the intersection: if the engagement does not
	// cover the hop target, it stays denied even though the sandbox pre-authorized it.
	engNarrow := Scope{CIDRs: []string{"10.0.1.0/24"}} // does NOT include 10.0.9.9
	mustDeny(t, engNarrow.intersect(sbxHop), hop)
	// And the sandbox's normal subnet is unaffected.
	mustAllow(t, engNarrow.intersect(sbxHop), "10.0.1.5")
}

func TestScopeFromContext_IntersectsAndKeepsEngagementID(t *testing.T) {
	binding := NewBinding()
	binding.Bind(42, "tid", "target", Scope{CIDRs: []string{"10.0.0.0/8"}})
	ctx := WithBinder(context.Background(), binding)

	// No sandbox config -> engagement scope unchanged (backward compat).
	sc, engID := ScopeFromContext(ctx)
	if engID != 42 {
		t.Fatalf("engID = %d, want 42", engID)
	}
	mustAllow(t, sc, "10.0.2.2")

	// A nil Config.Scope is a no-op (the shared compose sandbox).
	ctxNil := WithConfig(ctx, Config{ContainerName: "shared", Scope: nil})
	sc, engID = ScopeFromContext(ctxNil)
	if engID != 42 {
		t.Fatalf("engID with nil sandbox scope = %d, want 42", engID)
	}
	mustAllow(t, sc, "10.0.2.2")

	// A non-nil sandbox scope narrows the effective scope; engID is unchanged
	// (rate limiting and attribution key off the engagement, not the sandbox).
	sbx := Scope{CIDRs: []string{"10.0.1.0/24"}}
	ctxSbx := WithConfig(ctx, Config{ContainerName: "zoned", Scope: &sbx})
	sc, engID = ScopeFromContext(ctxSbx)
	if engID != 42 {
		t.Fatalf("engID after intersection = %d, want 42 (must stay the engagement's)", engID)
	}
	mustAllow(t, sc, "10.0.1.5")
	mustDeny(t, sc, "10.0.2.5")
}

func TestScopeFromContext_SandboxScopeEnforcedWithoutEngagement(t *testing.T) {
	// No engagement bound, but the sandbox carries a scope: the sandbox scope
	// still enforces (fail-closed posture), it never silently opens up.
	sbx := Scope{CIDRs: []string{"10.0.1.0/24"}}
	ctx := WithConfig(context.Background(), Config{Scope: &sbx})
	sc, engID := ScopeFromContext(ctx)
	if engID != 0 {
		t.Fatalf("engID = %d, want 0 (no engagement)", engID)
	}
	mustAllow(t, sc, "10.0.1.5")
	mustDeny(t, sc, "10.0.9.9")
}
