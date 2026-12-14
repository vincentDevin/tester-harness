package builtin

import (
	"context"
	"strings"
	"testing"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/intercept"
	"tester-harness/internal/mcp"
	"tester-harness/internal/roe"
	"tester-harness/internal/sandbox"
)

// A signed RoE's allow rule stands in for the operator's approval of a beacon
// deploy; nothing else does. The fixture has no approval queue, so a deploy
// that is held is refused.
func TestBeaconDeployPreAllowedOnlyBySignedRoE(t *testing.T) {
	t.Parallel()
	f := newBeaconToolsFixtureWith(t, false)
	rules := pgdb.NewInterceptRules(f.pool)
	deps := f.deps
	deps.server = mcp.NewServer(zap.NewNop())
	deps.rules = rules
	registerBeaconTools(deps)
	args := map[string]interface{}{"box": "lab-box", "technique": "linux-cron-beacon", "listener": "https://oast.example.com/x"}

	unbound := f.engagement(t, "roe-allow", true, nil, nil)
	engID, _, _ := sandbox.AttributionFromContext(unbound)
	bind := func(roeID int64) context.Context {
		t.Helper()
		ctx, err := sandbox.BindEngagement(context.Background(), engID, "", "roe-allow.example.com", []byte(`{}`),
			sandbox.EngagementState{RoE: sandbox.RoERefOf(&roeID, nil)})
		if err != nil {
			t.Fatal(err)
		}
		return ctx
	}
	addRule := func(pattern string, action intercept.Action, createdBy string, priority int) {
		t.Helper()
		eng := engID
		if _, err := rules.Create(context.Background(), intercept.Rule{Name: createdBy + " " + pattern, Enabled: true,
			Priority: priority, EngagementID: &eng, MatchType: intercept.MatchTool, Pattern: pattern,
			Action: action, CreatedBy: createdBy}); err != nil {
			t.Fatal(err)
		}
	}
	deploy := func(ctx context.Context) (string, bool) {
		t.Helper()
		res, _, err := deps.server.CallTool(ctx, "beacon_test_deploy", args)
		if err != nil {
			t.Fatal(err)
		}
		return res.Content[0].Text, res.IsError
	}

	addRule("beacon_test_*", intercept.Allow, "operator", roe.RulePriority)
	if text, isErr := deploy(bind(7)); !isErr || !strings.Contains(text, "approval") {
		t.Errorf("an operator rule must not stand in for approval: %q", text)
	}
	addRule("beacon_test_*", intercept.Allow, roe.CreatedBy(7), roe.RulePriority)
	if text, isErr := deploy(bind(8)); !isErr || !strings.Contains(text, "approval") {
		t.Errorf("a superseded RoE's rule must not stand in for approval: %q", text)
	}
	if text, isErr := deploy(bind(7)); isErr || !strings.Contains(text, "Deployed persistence test") {
		t.Errorf("the signed RoE pre-allows the deploy: %q", text)
	}

	addRule("beacon_test_deploy", intercept.Deny, "operator", 1)
	if text, isErr := deploy(bind(7)); !isErr || !strings.Contains(text, "not deployed") {
		t.Errorf("a deny rule refuses the deploy: %q", text)
	}
}

func TestBeaconRoEDecisionFallsBackToApproval(t *testing.T) {
	t.Parallel()
	f := newBeaconToolsFixtureWith(t, false)
	ctx := f.engagement(t, "roe-closed", true, nil, nil)
	engID, _, _ := sandbox.AttributionFromContext(ctx)
	roeID := int64(3)
	bound, err := sandbox.BindEngagement(context.Background(), engID, "", "x", []byte(`{}`), sandbox.EngagementState{RoE: sandbox.RoERefOf(&roeID, nil)})
	if err != nil {
		t.Fatal(err)
	}
	if ok, denied := f.deps.roeDecision(bound, engID, "lab-box", "linux-cron-beacon"); ok || denied != "" {
		t.Errorf("no rules store = (%v, %q), want the approval hold", ok, denied)
	}
	d := f.deps
	d.rules = pgdb.NewInterceptRules(f.pool)
	if ok, _ := d.roeDecision(ctx, engID, "lab-box", "linux-cron-beacon"); ok {
		t.Error("no RoE in force must not pre-allow")
	}
	f.pool.Close()
	if ok, denied := d.roeDecision(bound, engID, "lab-box", "linux-cron-beacon"); ok || denied != "" {
		t.Errorf("unreadable rules = (%v, %q), want the approval hold", ok, denied)
	}
}
