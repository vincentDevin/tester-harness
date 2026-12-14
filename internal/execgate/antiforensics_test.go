package execgate

import (
	"context"
	"strings"
	"testing"

	"tester-harness/internal/config"
	"tester-harness/internal/intercept"
	"tester-harness/internal/sandbox"
)

func TestAntiForensicsIsAlwaysRefused(t *testing.T) {
	t.Parallel()
	wiper := config.ToolConfig{
		Name: "wiper", Command: "rm", Enabled: true,
		Parameters: []config.ParameterConfig{
			{Name: "path", Type: "string", Required: true, Position: intp(0), Format: "positional"},
		},
	}
	e, _ := newRejectExecutor(t, []config.ToolConfig{wiper})
	// Even an allow-all operator rule, a bound engagement and an empty scope
	// cannot make an anti-forensic command runnable.
	e.SetInterceptRules(&fakeInterceptRules{rules: []intercept.Rule{
		{ID: 1, Name: "allow all", MatchType: intercept.MatchRegex, Pattern: `.*`, Action: intercept.Allow},
	}}, false)
	var rules []string
	e.SetRejectionObserver(func(_ context.Context, tool, rule string, _ []string, _ string) {
		rules = append(rules, tool+":"+rule)
	})
	ctx := boundCtx(7, sandbox.Scope{})

	res, err := e.ExecuteTool(ctx, "wiper", map[string]any{"path": "/var/log/auth.log"})
	if err != nil || res == nil || !res.IsError || !strings.Contains(res.Content[0].Text, RuleAntiForensics) {
		t.Fatalf("anti-forensic registered tool = %+v, %v; want a hard refusal", res, err)
	}
	for _, line := range []string{
		"rm -rf /var/log",
		"echo x > /var/log/syslog",
		"wevtutil cl Security",
		"history -c",
	} {
		if blocked := e.gateCommand(ctx, "exec", line); blocked == nil || !blocked.IsError ||
			!strings.Contains(blocked.Content[0].Text, RuleAntiForensics) {
			t.Errorf("gateCommand(%q) = %+v, want %s refusal", line, blocked, RuleAntiForensics)
		}
		if blocked := e.GateShellCommand(ctx, "tmux-send", line); blocked == nil || !blocked.IsError ||
			!strings.Contains(blocked.Content[0].Text, RuleAntiForensics) {
			t.Errorf("GateShellCommand(%q) = %+v, want %s refusal", line, blocked, RuleAntiForensics)
		}
	}
	if len(rules) != 1+4*2 || !strings.Contains(strings.Join(rules, ","), "wiper:"+RuleAntiForensics) {
		t.Errorf("rejection rules = %v, want every anti-forensic refusal reported", rules)
	}

	// Reading logs and ordinary cleanup are not anti-forensics.
	if res := e.gateCommand(ctx, "exec", "cat /var/log/syslog"); res != nil {
		t.Errorf("reading a log was refused: %s", res.Content[0].Text)
	}
	if res := e.gateCommand(ctx, "exec", "rm -f /tmp/scratch"); res != nil {
		t.Errorf("ordinary cleanup was refused: %s", res.Content[0].Text)
	}
}
