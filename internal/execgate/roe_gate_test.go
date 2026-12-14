package execgate

import (
	"context"
	"strings"
	"testing"

	"tester-harness/internal/config"
	"tester-harness/internal/sandbox"
)

// plannedCtx binds engagement 7 with scope, planned or not.
func plannedCtx(planned bool, scope sandbox.Scope) context.Context {
	b := sandbox.NewBinding()
	sandbox.BindTo(b, 7, "", "", sandbox.EngagementState{Scope: scope, Planned: planned})
	return sandbox.WithBinder(context.Background(), b)
}

func passiveTool() config.ToolConfig {
	t := pingerTool(true)
	t.Name, t.Passive = "passive-pinger", true
	return t
}

func localTool2() config.ToolConfig {
	t := pingerTool(true)
	no := false
	t.Name, t.TouchesTarget = "local-pinger", &no
	return t
}

func TestPlannedEngagementGate(t *testing.T) {
	e, _ := newRejectExecutor(t, []config.ToolConfig{pingerTool(true), passiveTool(), localTool2()})
	var rules []string
	e.SetRejectionObserver(func(_ context.Context, _, rule string, _ []string, _ string) { rules = append(rules, rule) })
	planned := plannedCtx(true, sandbox.Scope{})

	refused := func(text string) bool { return strings.Contains(text, "this engagement is planned") }
	for _, name := range []string{"pinger"} {
		res, err := e.ExecuteTool(planned, name, map[string]any{"target": "192.0.2.5"})
		if err != nil || res == nil || !res.IsError || !refused(res.Content[0].Text) {
			t.Fatalf("%s while planned = %+v, %v; want a roe_unsigned refusal", name, res, err)
		}
		if !strings.Contains(res.Content[0].Text, "propose_roe") {
			t.Errorf("refusal does not say how to proceed: %s", res.Content[0].Text)
		}
	}
	for _, name := range []string{"passive-pinger", "local-pinger"} {
		res, err := e.ExecuteTool(planned, name, map[string]any{"target": "192.0.2.5"})
		if err == nil && res != nil && res.IsError && refused(res.Content[0].Text) {
			t.Errorf("%s was refused while planned: %s", name, res.Content[0].Text)
		}
	}
	if res := e.gateCommand(planned, "exec", "cat notes.txt"); res == nil || !refused(res.Content[0].Text) {
		t.Errorf("exec while planned = %+v, want refused", res)
	}
	if res := e.GateShellCommand(planned, "tmux-send", "id"); res == nil || !refused(res.Content[0].Text) {
		t.Errorf("tmux-send while planned = %+v, want refused", res)
	}
	if len(rules) != 3 || rules[0] != RuleRoEUnsigned {
		t.Errorf("observer saw %v, want three %s", rules, RuleRoEUnsigned)
	}

	// A dry run only plans, so it may run before sign-off.
	if res := e.gateCommand(plannedCtx(true, sandbox.Scope{DryRun: true}), "exec", "nmap 192.0.2.5"); res == nil || !strings.Contains(res.Content[0].Text, "DRY RUN") {
		t.Errorf("dry run while planned = %+v, want a plan", res)
	}
	// Once signed, the gate steps aside.
	if res := e.gateCommand(plannedCtx(false, sandbox.Scope{}), "exec", "cat notes.txt"); res != nil {
		t.Errorf("exec after sign-off = %s, want it to proceed", res.Content[0].Text)
	}
}
