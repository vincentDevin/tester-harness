package execgate

import (
	"context"
	"strings"
	"testing"

	"tester-harness/internal/config"
	"tester-harness/internal/sandbox"
)

func heldCtx(held bool, scope sandbox.Scope) context.Context {
	b := sandbox.NewBinding()
	sandbox.BindTo(b, 7, "", "", sandbox.EngagementState{Scope: scope, Held: held, HoldReason: "client asked to pause"})
	return sandbox.WithBinder(context.Background(), b)
}

func TestHeldEngagementGate(t *testing.T) {
	e, _ := newRejectExecutor(t, []config.ToolConfig{pingerTool(true), passiveTool(), localTool2()})
	var rules, reasons []string
	e.SetRejectionObserver(func(_ context.Context, _, rule string, _ []string, reason string) {
		rules, reasons = append(rules, rule), append(reasons, reason)
	})
	held := heldCtx(true, sandbox.Scope{})
	refused := func(text string) bool { return strings.Contains(text, "on hold") }

	res, err := e.ExecuteTool(held, "pinger", map[string]any{"target": "192.0.2.5"})
	if err != nil || res == nil || !res.IsError || !refused(res.Content[0].Text) || !strings.Contains(res.Content[0].Text, "client asked to pause") {
		t.Fatalf("pinger while held = %+v, %v; want an engagement_on_hold refusal naming the reason", res, err)
	}
	for _, name := range []string{"passive-pinger", "local-pinger"} {
		res, err := e.ExecuteTool(held, name, map[string]any{"target": "192.0.2.5"})
		if err == nil && res != nil && res.IsError && refused(res.Content[0].Text) {
			t.Errorf("%s was refused while held: %s", name, res.Content[0].Text)
		}
	}
	if res := e.gateCommand(held, "exec", "id"); res == nil || !refused(res.Content[0].Text) {
		t.Errorf("exec while held = %+v, want refused", res)
	}
	if len(rules) != 2 || rules[0] != RuleEngagementOnHold || !strings.Contains(reasons[0], "client asked to pause") {
		t.Errorf("rejections = %v %v", rules, reasons)
	}

	// Released: the same call is no longer refused for the hold.
	if res, _ := e.ExecuteTool(heldCtx(false, sandbox.Scope{}), "pinger", map[string]any{"target": "192.0.2.5"}); res != nil && res.IsError && refused(res.Content[0].Text) {
		t.Errorf("a released engagement is still held: %s", res.Content[0].Text)
	}
	// A dry run plans without executing, so it may run while held.
	if res := e.requireNotHeld(heldCtx(true, sandbox.Scope{DryRun: true}), "pinger", true); res != nil {
		t.Errorf("dry run while held was refused: %+v", res)
	}
}
