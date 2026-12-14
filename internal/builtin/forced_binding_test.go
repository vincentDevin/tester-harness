package builtin

import (
	"context"
	"testing"
	"time"

	"tester-harness/internal/sandbox"
)

// TestForcedApprovalKeepsTheAuthorizationBound: the binding run_exploit
// forces approval under still bounds every call by the client authorization.
func TestForcedApprovalKeepsTheAuthorizationBound(t *testing.T) {
	t.Parallel()
	until := time.Now().Add(-time.Minute)
	ref := sandbox.AuthorizationRef{ID: 5, Scope: &sandbox.TargetScope{Hostnames: []string{".example.com"}}, ValidUntil: &until}
	b := sandbox.NewBinding()
	sandbox.BindTo(b, 7, "", "app.example.com", sandbox.EngagementState{Scope: sandbox.Scope{Hostnames: []string{".example.com"}}, Authorization: ref})
	scope, _ := sandbox.ScopeFromContext(sandbox.WithBinder(context.Background(), b))

	forced, _ := sandbox.ScopeFromContext(withForcedApproval(sandbox.WithBinder(context.Background(), b), 7, "", "app.example.com", scope))
	if got := forced.Authorization(); got.ID != ref.ID || got.Scope == nil || got.ValidUntil == nil {
		t.Fatalf("forced binding authorization = %+v, want %+v", got, ref)
	}
	if d := forced.Evaluate(sandbox.Request{Tool: "metasploit", Argv: []string{"app.example.com"}}); d.Rule != sandbox.RuleAuthorizationExpired {
		t.Errorf("a forced call after the authorization lapsed = %+v", d)
	}
	if forced.RequireApproval == nil || !forced.RequireApproval.HighRisk {
		t.Error("the forced binding no longer forces approval")
	}
}
