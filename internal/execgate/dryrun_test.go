package execgate

import (
	"context"
	"strings"
	"sync"
	"testing"

	"tester-harness/internal/config"
	"tester-harness/internal/sandbox"
)

// planRecorder collects what a dry run intended to do.
type planRecorder struct {
	mu      sync.Mutex
	actions []PlannedAction
}

func (p *planRecorder) observe(_ context.Context, a PlannedAction) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.actions = append(p.actions, a)
}

func (p *planRecorder) all() []PlannedAction {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]PlannedAction(nil), p.actions...)
}

func runWithScope(t *testing.T, e *Executor, sc sandbox.Scope, target string) (isError bool, text string) {
	t.Helper()
	b := sandbox.NewBinding()
	b.Bind(11, "", target, sc)
	ctx := sandbox.WithBinder(context.Background(), b)
	res, err := e.ExecuteTool(ctx, "pinger", map[string]interface{}{"target": target})
	if err != nil {
		t.Fatalf("ExecuteTool = error %v, want a result", err)
	}
	return res.IsError, res.Content[0].Text
}

// The core promise: nothing runs, and the agent is told so unambiguously.
func TestDryRunPlansInsteadOfExecuting(t *testing.T) {
	e, _ := newRejectExecutor(t, []config.ToolConfig{pingerTool(true)})
	rec := &planRecorder{}
	e.SetPlanObserver(rec.observe)

	sc := sandbox.Scope{CIDRs: []string{"10.0.0.0/8"}, DryRun: true}
	isErr, text := runWithScope(t, e, sc, "10.0.0.5")

	// Not an error: the action did exactly what plan-only mode asks. Marking it
	// an error would push the agent into retry-and-recover instead of planning.
	if isErr {
		t.Errorf("a planned action was reported as an error: %s", text)
	}
	if !strings.Contains(text, "PLANNED, NOT EXECUTED") {
		t.Errorf("result %q does not say the action did not run", text)
	}
	if !strings.Contains(text, "Would have run: pinger") {
		t.Errorf("result %q does not show what would have run", text)
	}
	// The failure this guards against: an agent reading empty output as a
	// clean result and reporting a finding it never observed.
	if !strings.Contains(text, "absence of output here is not evidence") {
		t.Error("the result does not warn against inferring a result from no output")
	}
	if !strings.Contains(text, "do not record findings from planned actions") {
		t.Error("the result does not tell the agent to withhold findings")
	}

	actions := rec.all()
	if len(actions) != 1 {
		t.Fatalf("recorded %d planned actions, want 1", len(actions))
	}
	if actions[0].Tool != "pinger" || actions[0].EngagementID != 11 {
		t.Errorf("planned action = %+v", actions[0])
	}
	if len(actions[0].Argv) == 0 {
		t.Error("the plan records no argv; there is nothing for an operator to review")
	}
}

// A rehearsal that hid policy denials would conceal the most useful thing it
// can tell you.
func TestDryRunStillReportsPolicyDenials(t *testing.T) {
	e, _ := newRejectExecutor(t, []config.ToolConfig{pingerTool(true)})
	rec := &planRecorder{}
	e.SetPlanObserver(rec.observe)

	sc := sandbox.Scope{
		CIDRs:  []string{"10.0.0.0/8"},
		Deny:   &sandbox.Targets{CIDRs: []string{"10.0.0.1/32"}},
		DryRun: true,
	}
	isErr, text := runWithScope(t, e, sc, "10.0.0.1")
	if !isErr {
		t.Fatal("a denied action was reported as a plan entry instead of a denial")
	}
	if !strings.Contains(text, sandbox.RuleDenyTarget) {
		t.Errorf("result %q does not name the deny rule", text)
	}
	if n := len(rec.all()); n != 0 {
		t.Errorf("a denied action was added to the plan (%d entries)", n)
	}
}

// A plan should show which actions a live run would stop to ask about, rather
// than discovering them one interruption at a time.
func TestDryRunSurfacesActionsThatWouldNeedApproval(t *testing.T) {
	e, _ := newRejectExecutor(t, []config.ToolConfig{pingerTool(true)})
	rec := &planRecorder{}
	e.SetPlanObserver(rec.observe)
	// Deliberately NO approval gate wired: a dry run must not block on a human,
	// because nothing is going to happen either way.
	sc := sandbox.Scope{
		CIDRs:           []string{"10.0.0.0/8"},
		RequireApproval: &sandbox.ApprovalRules{Tools: []string{"pinger"}},
		DryRun:          true,
	}

	isErr, text := runWithScope(t, e, sc, "10.0.0.5")
	if isErr {
		t.Fatalf("a dry run blocked on approval instead of planning: %s", text)
	}
	if !strings.Contains(text, "would first require operator approval") {
		t.Errorf("result %q does not flag the approval requirement", text)
	}

	actions := rec.all()
	if len(actions) != 1 {
		t.Fatalf("recorded %d actions, want 1", len(actions))
	}
	if !actions[0].WouldRequireApproval {
		t.Error("the plan does not mark the action as one that would need approval")
	}
	if actions[0].ApprovalReason == "" {
		t.Error("the plan does not say why approval would be needed")
	}
}

// Deployment-wide safe mode does not depend on an engagement asking for it.
func TestSafeModeOverridesEngagementPolicy(t *testing.T) {
	e, _ := newRejectExecutor(t, []config.ToolConfig{pingerTool(true)})
	rec := &planRecorder{}
	e.SetPlanObserver(rec.observe)
	e.SetSafeMode(true)

	// An engagement that never asked for a dry run.
	sc := sandbox.Scope{CIDRs: []string{"10.0.0.0/8"}}
	if isErr, text := runWithScope(t, e, sc, "10.0.0.5"); isErr {
		t.Fatalf("safe mode returned an error: %s", text)
	}
	if n := len(rec.all()); n != 1 {
		t.Fatalf("safe mode recorded %d planned actions, want 1", n)
	}

	// Even an engagement with no policy at all is covered.
	if isErr, _ := runWithScope(t, e, sandbox.Scope{}, "anything.example.com"); isErr {
		t.Error("safe mode errored on an unconstrained engagement")
	}
	if n := len(rec.all()); n != 2 {
		t.Errorf("safe mode planned %d actions, want 2", n)
	}
}

// Without dry run, nothing changes.
func TestNormalModeExecutes(t *testing.T) {
	skipIfNoHostEcho(t)
	e, _ := newRejectExecutor(t, []config.ToolConfig{pingerTool(true)})
	rec := &planRecorder{}
	e.SetPlanObserver(rec.observe)

	sc := sandbox.Scope{CIDRs: []string{"10.0.0.0/8"}}
	isErr, text := runWithScope(t, e, sc, "10.0.0.5")
	if isErr {
		t.Fatalf("a normal run failed: %s", text)
	}
	if strings.Contains(text, "PLANNED, NOT EXECUTED") {
		t.Error("a normal run was planned instead of executed")
	}
	if n := len(rec.all()); n != 0 {
		t.Errorf("a normal run produced %d plan entries, want 0", n)
	}
}

// The plan is reviewed by people and stored durably, so it gets the same
// redaction as any other persisted argv.
func TestPlannedArgvIsRedacted(t *testing.T) {
	e, _ := newRejectExecutor(t, []config.ToolConfig{pingerTool(true)})
	rec := &planRecorder{}
	e.SetPlanObserver(rec.observe)

	const secret = "hunter2-supersecret"
	b := sandbox.NewBinding()
	b.Bind(11, "", "10.0.0.5", sandbox.Scope{CIDRs: []string{"10.0.0.0/8"}, DryRun: true})
	ctx := sandbox.WithBinder(context.Background(), b)
	res, err := e.ExecuteTool(ctx, "pinger", map[string]interface{}{
		"target": "10.0.0.5", "password": secret,
	})
	if err != nil {
		t.Fatalf("ExecuteTool = %v", err)
	}

	actions := rec.all()
	if len(actions) != 1 {
		t.Fatalf("recorded %d actions, want 1", len(actions))
	}
	if joined := strings.Join(actions[0].Argv, " "); strings.Contains(joined, secret) {
		t.Fatalf("the plan recorded a credential: %s", joined)
	}
	// And it must not leak through the message the agent sees either.
	if strings.Contains(res.Content[0].Text, secret) {
		t.Fatal("the dry-run message echoed a credential back to the agent")
	}
}
