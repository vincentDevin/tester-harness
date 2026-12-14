package execgate

import (
	"context"
	"strings"
	"testing"
	"time"

	"tester-harness/internal/config"
	"tester-harness/internal/sandbox"
)

// TestGateBoundsCallsByTheAuthorization: a call the engagement's own scope
// allows is still refused outside the client authorization, or after it lapses.
func TestGateBoundsCallsByTheAuthorization(t *testing.T) {
	t.Parallel()
	e, _ := newRejectExecutor(t, []config.ToolConfig{pingerTool(true)})
	var observed []string
	e.SetRejectionObserver(func(_ context.Context, _, rule string, _ []string, _ string) { observed = append(observed, rule) })
	past := time.Now().Add(-time.Hour)
	for name, tc := range map[string]struct {
		ref    sandbox.AuthorizationRef
		target string
		rule   string
		remedy string
	}{
		"outside the authorization": {sandbox.AuthorizationRef{ID: 4, Scope: &sandbox.TargetScope{CIDRs: []string{"10.0.0.0/24"}}},
			"10.0.9.9", sandbox.RuleOutOfAuthorization, "only the client can extend"},
		"after it expired": {sandbox.AuthorizationRef{ID: 4, ValidUntil: &past},
			"10.0.0.5", sandbox.RuleAuthorizationExpired, "Stop and tell the operator"},
	} {
		b := sandbox.NewBinding()
		sandbox.BindTo(b, 1, "", tc.target, sandbox.EngagementState{Scope: sandbox.Scope{CIDRs: []string{"10.0.0.0/8"}}, Authorization: tc.ref})
		res, err := e.ExecuteTool(sandbox.WithBinder(context.Background(), b), "pinger", map[string]interface{}{"target": tc.target})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if text := res.Content[0].Text; !res.IsError || !strings.Contains(text, tc.rule) || !strings.Contains(text, tc.remedy) {
			t.Errorf("%s: result %q, want a refusal naming %s with its remedy", name, text, tc.rule)
		}
		if len(observed) == 0 || observed[len(observed)-1] != tc.rule {
			t.Errorf("%s: the refusal reached the security feed as %v, want %s", name, observed, tc.rule)
		}
	}
}
