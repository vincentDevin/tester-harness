package execgate

import (
	"context"
	"errors"
	"testing"

	"tester-harness/internal/config"
	"tester-harness/internal/sandbox"
)

// runRecorded runs pinger against target under sc, on a context that records
// why the gate refused it.
func runRecorded(t *testing.T, e *Executor, sc sandbox.Scope, target string) *Refusal {
	t.Helper()
	b := sandbox.NewBinding()
	b.Bind(7, "", "10.0.0.5", sc)
	ctx, refusal := WithRefusal(sandbox.WithBinder(context.Background(), b))
	if _, err := e.ExecuteTool(ctx, "pinger", map[string]interface{}{"target": target}); err != nil {
		t.Fatalf("ExecuteTool = error %v, want a result", err)
	}
	return refusal
}

// Each way the approval wait ends in a refusal records its own rule.
func TestApprovalRefusalsRecordTheirRule(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		gate *fakeGate
		want string
	}{
		"denied": {gate: func() *fakeGate {
			g := newFakeGate()
			g.decide = func(int64) (bool, string) { return false, "no" }
			return g
		}(), want: RuleApprovalDenied},
		"expired":     {gate: newFakeGate(), want: RuleApprovalExpired},
		"not queued":  {gate: func() *fakeGate { g := newFakeGate(); g.createErr = errors.New("database is down"); return g }(), want: RuleApprovalUnavailable},
		"no approval": {want: RuleApprovalUnavailable},
	} {
		e, _ := newRejectExecutor(t, []config.ToolConfig{pingerTool(true)})
		if c.gate != nil {
			e.SetApprovals(OperatorApproval{Gate: c.gate})
		}
		if got := runRecorded(t, e, gatedScope(), "10.0.0.5").Rule(); got != c.want {
			t.Errorf("%s: rule = %q, want %q", name, got, c.want)
		}
	}
}

// A gate refusal records the gate's rule; the observer still hears of it.
func TestGateRefusalRecordsItsRule(t *testing.T) {
	t.Parallel()
	e, _ := newRejectExecutor(t, []config.ToolConfig{pingerTool(true)})
	var observed string
	e.SetRejectionObserver(func(_ context.Context, _, rule string, _ []string, _ string) { observed = rule })
	refusal := runRecorded(t, e, sandbox.Scope{CIDRs: []string{"10.0.0.0/8"}}, "192.0.2.9")
	if refusal.Rule() != sandbox.RuleOutOfScope || observed != sandbox.RuleOutOfScope {
		t.Errorf("rule = %q, observed %q", refusal.Rule(), observed)
	}
}

// Running a tool on the harness host when that is not allowed is refused,
// with its own rule.
func TestLocalTransportRefusalRecordsItsRule(t *testing.T) {
	t.Parallel()
	e, _ := newRejectExecutor(t, []config.ToolConfig{pingerTool(true)})
	e.SetLocalTransportAllowed(false)
	if got := runRecorded(t, e, sandbox.Scope{CIDRs: []string{"10.0.0.0/8"}}, "10.0.0.5").Rule(); got != RuleLocalTransport {
		t.Errorf("rule = %q", got)
	}
}

// A tool that runs and fails records its exit; nothing refused it.
func TestExecFailureIsRecorded(t *testing.T) {
	skipIfNoHostEcho(t)
	t.Parallel()
	failing := pingerTool(true)
	failing.Command = "false"
	e, _ := newRejectExecutor(t, []config.ToolConfig{failing})
	refusal := runRecorded(t, e, sandbox.Scope{CIDRs: []string{"10.0.0.0/8"}}, "10.0.0.5")
	failed, exitCode, timedOut := refusal.ExecFailure()
	if !failed || exitCode == nil || *exitCode != 1 || timedOut || refusal.Rule() != "" {
		t.Errorf("failure = %v %v %v, rule %q", failed, exitCode, timedOut, refusal.Rule())
	}
}

// The first refusal stopped the call; later ones do not replace it. A
// context that did not ask records nothing.
func TestRefusalKeepsTheFirstRule(t *testing.T) {
	t.Parallel()
	ctx, refusal := WithRefusal(context.Background())
	NoteRefusal(ctx, "first")
	NoteRefusal(ctx, "second")
	if refusal.Rule() != "first" {
		t.Errorf("rule = %q", refusal.Rule())
	}
	if failed, _, _ := refusal.ExecFailure(); failed {
		t.Error("a refused call did not run")
	}
	NoteRefusal(context.Background(), "nobody asked")
	noteExecFailure(context.Background(), nil, true)
}
