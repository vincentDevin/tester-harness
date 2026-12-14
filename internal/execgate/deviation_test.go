package execgate

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/intercept"
	"tester-harness/internal/roe"
	"tester-harness/internal/sandbox"
)

type fakeDeviations struct {
	policy    roe.DeviationPolicy
	approved  int
	policyErr error
	countErr  error
}

func (f fakeDeviations) Policy(context.Context, int64) (roe.DeviationPolicy, error) {
	return f.policy, f.policyErr
}
func (f fakeDeviations) Approved(context.Context, int64) (int, error) { return f.approved, f.countErr }

func TestApplyDeviationPolicy(t *testing.T) {
	t.Parallel()
	held := sandbox.Decision{RequiresApproval: true, Rule: RuleInterceptAsk, Reason: "no rule decided it", Deviation: roe.DeviationTool}
	signed := sandbox.NewBinding()
	sandbox.BindTo(signed, 1, "", "app.example.com", sandbox.EngagementState{RoE: sandbox.RoERef{RoEID: 9}})
	underRoE := sandbox.WithBinder(context.Background(), signed)
	e, _ := newRejectExecutor(t, nil)

	if d := e.applyDeviationPolicy(context.Background(), held); d.Deviation != "" || !d.RequiresApproval {
		t.Errorf("no signed RoE: %+v, want an untagged approval", d)
	}
	if d := e.applyDeviationPolicy(underRoE, held); d != held {
		t.Errorf("no deviations reader: %+v, want it held as is", d)
	}
	onScript := sandbox.Decision{RequiresApproval: true, Rule: RuleInterceptAsk}
	e.SetDeviations(fakeDeviations{policy: roe.DeviationPolicy{Tools: roe.DeviationDeny}})
	if d := e.applyDeviationPolicy(underRoE, onScript); d != onScript {
		t.Errorf("an on-script approval was touched: %+v", d)
	}

	for name, tc := range map[string]struct {
		src  fakeDeviations
		rule string
	}{
		"ask":           {fakeDeviations{}, ""},
		"under the cap": {fakeDeviations{policy: roe.DeviationPolicy{MaxApproved: 3}, approved: 2}, ""},
		"denied":        {fakeDeviations{policy: roe.DeviationPolicy{Tools: roe.DeviationDeny}}, RuleDeviationDenied},
		"budget spent":  {fakeDeviations{policy: roe.DeviationPolicy{MaxApproved: 3}, approved: 3}, RuleDeviationBudgetExhausted},
		"no policy":     {fakeDeviations{policyErr: errors.New("gone")}, RuleDeviationUnavailable},
		"no count":      {fakeDeviations{policy: roe.DeviationPolicy{MaxApproved: 1}, countErr: errors.New("gone")}, RuleDeviationUnavailable},
		"exploits deny": {fakeDeviations{policy: roe.DeviationPolicy{Exploits: roe.DeviationDeny}}, ""},
	} {
		e.SetDeviations(tc.src)
		d := e.applyDeviationPolicy(underRoE, held)
		switch {
		case tc.rule == "" && (d.Rule != RuleInterceptAsk || !d.RequiresApproval || d.Deviation != roe.DeviationTool):
			t.Errorf("%s: %+v, want it held as a tool deviation", name, d)
		case tc.rule != "" && (d.Rule != tc.rule || d.Allowed || d.RequiresApproval || d.Reason == ""):
			t.Errorf("%s: %+v, want a refusal %s", name, d, tc.rule)
		}
	}
	if d := DeviationDecision(context.Background(), fakeDeviations{policy: roe.DeviationPolicy{Exploits: roe.DeviationDeny}}, 9,
		sandbox.Decision{RequiresApproval: true, Deviation: roe.DeviationExploit}); d.Rule != RuleDeviationDenied ||
		!strings.Contains(d.Reason, "exploit deviations") {
		t.Errorf("exploit deny = %+v", d)
	}
}

// TestFallbackAskIsADeviationUnderASignedRoE: only the fallback's ask, under
// a signed RoE, is a deviation; a rule's ask is planned.
func TestFallbackAskIsADeviationUnderASignedRoE(t *testing.T) {
	t.Parallel()
	e := interceptExecutor(t, &fakeInterceptRules{rules: testInterceptRules}, false)
	signed := sandbox.NewBinding()
	sandbox.BindTo(signed, 7, "", "", sandbox.EngagementState{RoE: sandbox.RoERef{RoEID: 4}})
	ctx := sandbox.WithBinder(context.Background(), signed)

	hydra := intercept.Call{Tool: "hydra", Args: []string{"-l", "a", "ssh://192.0.2.5"}}
	if d := e.evaluatePolicy(ctx, "hydra", hydra.Args, hydra); !d.RequiresApproval || d.Deviation != roe.DeviationTool {
		t.Errorf("the fallback's ask under a signed RoE = %+v, want a tool deviation", d)
	}
	sqlmap := intercept.Call{Tool: "sqlmap", Args: []string{"-u", "http://192.0.2.5/", "--os-shell"}}
	if d := e.evaluatePolicy(ctx, "sqlmap", sqlmap.Args, sqlmap); !d.RequiresApproval || d.Deviation != "" {
		t.Errorf("a rule's ask = %+v, want an on-script approval", d)
	}
	e.SetDeviations(fakeDeviations{policy: roe.DeviationPolicy{Tools: roe.DeviationDeny}})
	if d := e.evaluatePolicy(ctx, "hydra", hydra.Args, hydra); d.Rule != RuleDeviationDenied {
		t.Errorf("a denied tool deviation = %+v", d)
	}
	if d := e.evaluatePolicy(boundCtx(7, sandbox.Scope{}), "hydra", hydra.Args, hydra); d.Deviation != "" || !d.RequiresApproval {
		t.Errorf("with no signed RoE = %+v, want an untagged approval", d)
	}
}

func TestHeldCallTakesItsDeviationFromContext(t *testing.T) {
	t.Parallel()
	e, _ := newRejectExecutor(t, nil)
	gate := &scriptedGate{decided: pgdb.ApprovalRequest{Status: pgdb.ApprovalApproved}}
	e.SetApprovals(OperatorApproval{Gate: gate, Poll: time.Millisecond})
	if DeviationFromContext(context.Background()) != "" {
		t.Error("a bare context carries a deviation")
	}
	ctx := WithDeviation(approvalCtx(3), roe.DeviationExploit)
	if ok, text := e.awaitApproval(ctx, "metasploit", []string{"run"}, sandbox.Decision{Reason: "forced"}); !ok {
		t.Fatalf("awaitApproval = %q", text)
	}
	if ok, _ := e.awaitApproval(ctx, "metasploit", []string{"run"}, sandbox.Decision{Reason: "x", Deviation: roe.DeviationTool}); !ok {
		t.Fatal("second approval")
	}
	if len(gate.created) != 2 || gate.created[0].Deviation != roe.DeviationExploit || gate.created[1].Deviation != roe.DeviationTool {
		t.Errorf("recorded deviations = %+v, want the context's, unless the decision names its own", gate.created)
	}
}
