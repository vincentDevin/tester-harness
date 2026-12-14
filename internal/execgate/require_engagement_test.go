package execgate

import (
	"context"
	"strings"
	"testing"

	"tester-harness/internal/config"
)

func localTool() config.ToolConfig {
	t := pingerTool(true)
	t.Name = "hasher"
	off := false
	t.TouchesTarget = &off
	return t
}

func TestRequireEngagementRefusesUnboundTargetTools(t *testing.T) {
	skipIfNoHostEcho(t)
	e, _ := newRejectExecutor(t, []config.ToolConfig{pingerTool(true), localTool()})
	e.SetRequireEngagement(true)
	var rules []string
	e.SetRejectionObserver(func(_ context.Context, tool, rule string, _ []string, _ string) {
		rules = append(rules, tool+":"+rule)
	})
	unbound := context.Background()

	res, err := e.ExecuteTool(unbound, "pinger", map[string]interface{}{"target": "198.51.100.7"})
	if err != nil || res == nil || !res.IsError || !strings.Contains(res.Content[0].Text, "start_engagement") {
		t.Fatalf("an unbound target tool must be refused, got %+v %v", res, err)
	}
	if res := e.gateCommand(unbound, "exec", "id"); res == nil || !res.IsError {
		t.Fatal("unbound exec must be refused")
	}
	if res := e.GateShellCommand(unbound, "tmux-send", "id"); res == nil || !res.IsError {
		t.Fatal("unbound tmux-send must be refused")
	}
	if strings.Join(rules, ",") != "pinger:no_engagement,exec:no_engagement,tmux-send:no_engagement" {
		t.Errorf("each refusal should be reported with rule no_engagement, got %v", rules)
	}

	// A tool that declares touches_target: false still runs unbound.
	if res, err := e.ExecuteTool(unbound, "hasher", map[string]interface{}{"target": "5f4dcc3b"}); err != nil || res.IsError {
		t.Fatalf("a local-only tool must run without an engagement, got %+v %v", res, err)
	}
	// Bound to an engagement, the target tool runs (in scope).
	if res, err := e.ExecuteTool(scopedCtx("198.51.100.0/24"), "pinger", map[string]interface{}{"target": "198.51.100.7"}); err != nil || res.IsError {
		t.Fatalf("a bound, in-scope call must run, got %+v %v", res, err)
	}
}

func TestRequireEngagementOffKeepsLegacyBehaviour(t *testing.T) {
	skipIfNoHostEcho(t)
	e, _ := newRejectExecutor(t, []config.ToolConfig{pingerTool(true)})
	e.SetRequireEngagement(false)
	if res, err := e.ExecuteTool(context.Background(), "pinger", map[string]interface{}{"target": "198.51.100.7"}); err != nil || res.IsError {
		t.Fatalf("with the requirement off an unbound call runs as before, got %+v %v", res, err)
	}
}

func TestReachesTargetsDefaultsToTrue(t *testing.T) {
	on, off := true, false
	for _, c := range []struct {
		flag *bool
		want bool
	}{{nil, true}, {&on, true}, {&off, false}} {
		if got := (config.ToolConfig{TouchesTarget: c.flag}).ReachesTargets(); got != c.want {
			t.Errorf("TouchesTarget=%v: ReachesTargets = %v, want %v", c.flag, got, c.want)
		}
	}
}
