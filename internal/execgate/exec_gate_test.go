package execgate

import (
	"context"
	"strings"
	"testing"

	"tester-harness/internal/sandbox"
)

func TestDetectUnsafeShell(t *testing.T) {
	unsafe := []string{
		"curl http://$(cat /tmp/t)",
		"curl `cat t`",
		"nmap ${TARGET}",
		"curl $TARGET",
		"cat <(curl x)",
		`echo "value is $HOME"`, // $ is active inside double quotes
	}
	for _, c := range unsafe {
		if ok, _ := detectUnsafeShell(c); !ok {
			t.Errorf("detectUnsafeShell(%q) = safe, want unsafe", c)
		}
	}
	safe := []string{
		"curl http://10.0.0.5/path",
		"nmap -p 80 10.0.0.5",
		"echo 'literal $HOME stays literal'", // $ inside single quotes is literal
		"nc 10.0.0.5 80",
	}
	for _, c := range safe {
		if ok, reason := detectUnsafeShell(c); ok {
			t.Errorf("detectUnsafeShell(%q) = unsafe (%s), want safe", c, reason)
		}
	}
}

func TestTokenizeShellWords(t *testing.T) {
	got := tokenizeShellWords("curl http://a.com/x ; nc b.com 80 | tee out")
	want := []string{"curl", "http://a.com/x", "nc", "b.com", "80", "tee", "out"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("tokens = %v, want %v", got, want)
	}
	got = tokenizeShellWords(`sh -c 'echo hi' && id`)
	want = []string{"sh", "-c", "echo hi", "id"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("tokens = %v, want %v", got, want)
	}
}

func scopedCtx(cidr string) context.Context {
	b := sandbox.NewBinding()
	b.Bind(1, "", "", sandbox.Scope{CIDRs: []string{cidr}})
	return sandbox.WithBinder(context.Background(), b)
}

func TestGateCommandNoScopeProceeds(t *testing.T) {
	e, _ := newRejectExecutor(t, nil)
	if res := e.gateCommand(context.Background(), "exec", "curl http://anything.example/"); res != nil {
		t.Fatalf("with no active scope, gateCommand should proceed (nil), got %+v", res)
	}
}

func TestGateCommandInScopeProceeds(t *testing.T) {
	e, _ := newRejectExecutor(t, nil)
	ctx := scopedCtx("10.0.0.0/8")
	if res := e.gateCommand(ctx, "exec", "curl http://10.0.5.5/health"); res != nil {
		t.Fatalf("in-scope target should proceed (nil), got error result: %s", res.Content[0].Text)
	}
}

func TestGateCommandOutOfScopeRejected(t *testing.T) {
	e, _ := newRejectExecutor(t, nil)
	ctx := scopedCtx("10.0.0.0/8")
	res := e.gateCommand(ctx, "exec", "curl http://192.168.1.1/")
	if res == nil || !res.IsError {
		t.Fatalf("out-of-scope target must be rejected, got %+v", res)
	}
	if !strings.Contains(res.Content[0].Text, "scope") {
		t.Errorf("rejection should mention scope, got %q", res.Content[0].Text)
	}
}

func TestGateCommandRejectsSubstitutionUnderScope(t *testing.T) {
	e, _ := newRejectExecutor(t, nil)
	ctx := scopedCtx("10.0.0.0/8")
	res := e.gateCommand(ctx, "exec", "curl http://$(hostname)/")
	if res == nil || !res.IsError {
		t.Fatalf("substitution under active scope must be rejected, got %+v", res)
	}
	if !strings.Contains(res.Content[0].Text, "substitution") && !strings.Contains(res.Content[0].Text, "expansion") {
		t.Errorf("rejection should explain the unsafe construct, got %q", res.Content[0].Text)
	}
	// The same obfuscated command is fine when no engagement scope is active.
	if res := e.gateCommand(context.Background(), "exec", "curl http://$(hostname)/"); res != nil {
		t.Fatalf("unscoped exec should be unrestricted, got %+v", res)
	}
}

func TestGateCommandRejectionsReachObserver(t *testing.T) {
	e, _ := newRejectExecutor(t, nil)
	type seen struct{ tool, rule string }
	var got []seen
	e.SetRejectionObserver(func(_ context.Context, tool, rule string, _ []string, _ string) {
		got = append(got, seen{tool, rule})
	})
	ctx := scopedCtx("10.0.0.0/8")
	_ = e.gateCommand(ctx, "exec", "curl http://192.168.1.1/")
	_ = e.gateCommand(ctx, "exec", "curl http://$(hostname)/")
	if len(got) != 2 || got[0] != (seen{"exec", sandbox.RuleOutOfScope}) || got[1] != (seen{"exec", RuleUnsafeShell}) {
		t.Fatalf("observer saw %+v", got)
	}
}

func TestGateShellCommandGatesTmuxSendUnderItsOwnName(t *testing.T) {
	e, _ := newRejectExecutor(t, nil)
	ctx := scopedCtx("10.0.0.0/8")
	for _, cmd := range []string{"curl http://192.168.1.1/", "curl -s http://10.0.0.5/c?d=$(id)"} {
		res := e.GateShellCommand(ctx, "tmux-send", cmd)
		if res == nil || !res.IsError {
			t.Fatalf("tmux-send %q under scope must be rejected, got %+v", cmd, res)
		}
		if !strings.Contains(res.Content[0].Text, "tmux-send") {
			t.Errorf("rejection should name tmux-send, got %q", res.Content[0].Text)
		}
	}
	if res := e.GateShellCommand(context.Background(), "tmux-send", "id"); res != nil {
		t.Errorf("with no engagement policy bound the command proceeds as before, got %+v", res)
	}
}
