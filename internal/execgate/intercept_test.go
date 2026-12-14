package execgate

import (
	"context"
	"errors"
	"strings"
	"testing"

	"tester-harness/internal/config"
	"tester-harness/internal/intercept"
	"tester-harness/internal/redact"
	"tester-harness/internal/sandbox"
)

type fakeInterceptRules struct {
	rules []intercept.Rule
	err   error
	calls []int64
}

func (f *fakeInterceptRules) Active(_ context.Context, engagementID int64) ([]intercept.Rule, error) {
	f.calls = append(f.calls, engagementID)
	return f.rules, f.err
}

var testInterceptRules = []intercept.Rule{
	{ID: 1, Name: "Delete the filesystem root", MatchType: intercept.MatchRegex,
		Pattern: `(^|[\s;&|(])rm\s+(-\S+\s+)*/\*?(\s|[;&|)]|$)`, Action: intercept.Deny, Reason: "Deletes the root filesystem."},
	{ID: 2, Name: "sqlmap OS shell", MatchType: intercept.MatchRegex, Pattern: `--os-shell\b`, Action: intercept.Ask},
	{ID: 3, Name: "Recon: nmap", MatchType: intercept.MatchArgv, Pattern: `["nmap"]`, Action: intercept.Allow},
	{ID: 4, Name: "Recon: pinger", MatchType: intercept.MatchTool, Pattern: "pinger", Action: intercept.Allow},
}

// boundCtx binds engagement id with scope.
func boundCtx(id int64, scope sandbox.Scope) context.Context {
	b := sandbox.NewBinding()
	b.Bind(id, "", "", scope)
	return sandbox.WithBinder(context.Background(), b)
}

func interceptExecutor(t *testing.T, src InterceptRules, strict bool) *Executor {
	t.Helper()
	e, _ := newRejectExecutor(t, []config.ToolConfig{pingerTool(true)})
	e.SetInterceptRules(src, strict)
	return e
}

func TestEvaluatePolicyIntercept(t *testing.T) {
	// The engagement's approval clause names the tool, here exec itself.
	approveTools := sandbox.Scope{RequireApproval: &sandbox.ApprovalRules{Tools: []string{"exec"}}}
	cases := []struct {
		name     string
		strict   bool
		ctx      context.Context
		tool     string
		call     intercept.Call
		allowed  bool
		approval bool
		rule     string
	}{
		{"rules apply under an engagement with no scope", false, boundCtx(7, sandbox.Scope{}), "exec",
			intercept.Call{Tool: "exec", Line: `bash -c "rm -rf /"`}, false, false, RuleInterceptDeny},
		{"ask rule asks", false, boundCtx(7, sandbox.Scope{}), "sqlmap",
			intercept.Call{Tool: "sqlmap", Args: []string{"-u", "http://192.0.2.5/", "--os-shell"}}, false, true, RuleInterceptAsk},
		{"unmatched high risk asks", false, boundCtx(7, sandbox.Scope{}), "hydra",
			intercept.Call{Tool: "hydra", Args: []string{"-l", "a", "ssh://192.0.2.5"}}, false, true, RuleInterceptAsk},
		{"unmatched ordinary command runs", false, boundCtx(7, sandbox.Scope{}), "exec",
			intercept.Call{Tool: "exec", Line: "cat notes.txt"}, true, false, ""},
		{"strict asks about the unmatched", true, boundCtx(7, sandbox.Scope{}), "exec",
			intercept.Call{Tool: "exec", Line: "cat notes.txt"}, false, true, RuleInterceptAsk},
		{"an allow rule supersedes the engagement's approval clause", false, boundCtx(7, approveTools), "exec",
			intercept.Call{Tool: "exec", Line: "nmap -sV 10.0.0.5"}, true, false, ""},
		{"the fallback leaves the approval clause in force", false, boundCtx(7, approveTools), "exec",
			intercept.Call{Tool: "exec", Line: "cat notes.txt"}, false, true, sandbox.RuleRequiresApproval},
		{"scope deny beats an allow rule", false, boundCtx(7, sandbox.Scope{CIDRs: []string{"10.0.0.0/8"}}), "exec",
			intercept.Call{Tool: "exec", Line: "nmap 192.0.2.5"}, false, false, sandbox.RuleOutOfScope},
		{"unbound calls skip the rules", false, context.Background(), "exec",
			intercept.Call{Tool: "exec", Line: "rm -rf /"}, true, false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := &fakeInterceptRules{rules: testInterceptRules}
			e := interceptExecutor(t, src, tc.strict)
			argv := tokenizeShellWords(tc.call.Line)
			if tc.call.Line == "" {
				argv = tc.call.Args
			}
			d := e.evaluatePolicy(tc.ctx, tc.tool, argv, tc.call)
			if d.Allowed != tc.allowed || d.RequiresApproval != tc.approval || d.Rule != tc.rule {
				t.Fatalf("decision = %+v, want allowed=%v approval=%v rule=%q", d, tc.allowed, tc.approval, tc.rule)
			}
			if _, engID := sandbox.ScopeFromContext(tc.ctx); engID > 0 && tc.rule != sandbox.RuleOutOfScope &&
				(len(src.calls) == 0 || src.calls[0] != engID) {
				t.Errorf("rules loaded for %v, want engagement %d", src.calls, engID)
			}
		})
	}
}

func TestEvaluatePolicyInterceptFailsClosed(t *testing.T) {
	for name, src := range map[string]*fakeInterceptRules{
		"store error":  {err: errors.New("connection refused")},
		"invalid rule": {rules: []intercept.Rule{{ID: 9, Name: "bad", MatchType: intercept.MatchRegex, Pattern: "(", Action: intercept.Deny}}},
	} {
		t.Run(name, func(t *testing.T) {
			e := interceptExecutor(t, src, false)
			d := e.evaluatePolicy(boundCtx(7, sandbox.Scope{}), "exec", []string{"ls"}, intercept.Call{Tool: "exec", Line: "ls"})
			if d.Allowed || d.RequiresApproval || d.Rule != RuleInterceptUnavailable {
				t.Fatalf("decision = %+v, want a %s deny", d, RuleInterceptUnavailable)
			}
			if strings.Contains(d.Reason, "connection refused") {
				t.Errorf("reason leaks the store error to the agent: %q", d.Reason)
			}
		})
	}
}

func TestGateCommandIntercept(t *testing.T) {
	src := &fakeInterceptRules{rules: testInterceptRules}
	e := interceptExecutor(t, src, false)
	var rules []string
	e.SetRejectionObserver(func(_ context.Context, _, rule string, _ []string, _ string) { rules = append(rules, rule) })
	ctx := boundCtx(7, sandbox.Scope{})

	res := e.gateCommand(ctx, "exec", "nmap 192.0.2.5; sudo env X=1 rm -rf /")
	if res == nil || !res.IsError {
		t.Fatalf("a wrapped root delete must be refused, got %+v", res)
	}
	text := res.Content[0].Text
	for _, want := range []string{RuleInterceptDeny, "Delete the filesystem root", "An operator rule forbids"} {
		if !strings.Contains(text, want) {
			t.Errorf("refusal %q lacks %q", text, want)
		}
	}
	if len(rules) != 1 || rules[0] != RuleInterceptDeny {
		t.Errorf("observer saw %v, want one %s", rules, RuleInterceptDeny)
	}

	if res := e.gateCommand(ctx, "exec", "nmap -sV 192.0.2.5 | tee scan.txt"); res != nil {
		t.Errorf("an allowed command must run, got %s", res.Content[0].Text)
	}
	// With no scope, substitutions are not refused outright; a computed
	// program asks, and with no approval queue that refuses.
	res = e.gateCommand(ctx, "exec", "$TOOL -x")
	if res == nil || !strings.Contains(res.Content[0].Text, "requires operator approval") {
		t.Errorf("a computed program must go to approval, got %+v", res)
	}
	if res := e.GateShellCommand(ctx, "tmux-send", "rm -rf /"); res == nil || !strings.Contains(res.Content[0].Text, "tmux-send") {
		t.Errorf("tmux-send must be judged by the rules under its own name, got %+v", res)
	}
}

func TestGateCommandWithoutRulesKeepsPriorBehaviour(t *testing.T) {
	e, _ := newRejectExecutor(t, nil)
	if res := e.gateCommand(boundCtx(7, sandbox.Scope{}), "exec", "rm -rf /tmp/x"); res != nil {
		t.Fatalf("with no rules configured an unscoped engagement proceeds, got %+v", res)
	}
}

func TestExecuteToolInterceptMasksSecrets(t *testing.T) {
	const secret = "hunter2-supersecret"
	src := &fakeInterceptRules{rules: []intercept.Rule{{ID: 1, Name: "no pinger", MatchType: intercept.MatchTool, Pattern: "pinger", Action: intercept.Deny}}}
	e := interceptExecutor(t, src, false)
	e.SetRedactor(redact.New([]config.ToolConfig{pingerTool(true)}))
	var reason string
	e.SetRejectionObserver(func(_ context.Context, _, _ string, _ []string, r string) { reason = r })

	res, err := e.ExecuteTool(boundCtx(7, sandbox.Scope{}), "pinger", map[string]any{"target": "192.0.2.5", "password": secret})
	if err != nil || res == nil || !res.IsError {
		t.Fatalf("ExecuteTool = %+v, %v; want a refusal", res, err)
	}
	if !strings.Contains(res.Content[0].Text, RuleInterceptDeny) {
		t.Errorf("refusal = %q, want %s", res.Content[0].Text, RuleInterceptDeny)
	}
	for _, s := range []string{res.Content[0].Text, reason} {
		if strings.Contains(s, secret) {
			t.Errorf("the refusal leaks the password: %q", s)
		}
	}
}
