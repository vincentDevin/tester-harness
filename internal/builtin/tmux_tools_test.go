package builtin

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"go.uber.org/zap"

	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"
)

func TestValidTmuxSessionName(t *testing.T) {
	t.Parallel()
	for _, s := range []string{"web", "web-recon", "engagement-9", "a_b1"} {
		if !validTmuxSessionName(s) {
			t.Errorf("validTmuxSessionName(%q) = false, want true", s)
		}
	}
	for _, s := range []string{"", "-lead", "has space", strings.Repeat("a", 65)} {
		if validTmuxSessionName(s) {
			t.Errorf("validTmuxSessionName(%q) = true, want false", s)
		}
	}
}

func TestDeriveSessionName(t *testing.T) {
	t.Parallel()
	if got, err := deriveSessionName("my-sess", 0); err != nil || got != "my-sess" {
		t.Errorf("deriveSessionName(valid override) = %q,%v want my-sess,nil", got, err)
	}
	if _, err := deriveSessionName("-bad", 0); err == nil {
		t.Error("deriveSessionName(invalid override) should error")
	}
	if got, _ := deriveSessionName("", 9); got != "engagement-9" {
		t.Errorf("deriveSessionName(\"\",9) = %q, want engagement-9", got)
	}
	if got, _ := deriveSessionName("", 0); got != tmuxDefaultSession {
		t.Errorf("deriveSessionName(\"\",0) = %q, want %q", got, tmuxDefaultSession)
	}
}

func TestClampInt(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ v, lo, hi, want int }{
		{5, 0, 10, 5}, {-1, 0, 10, 0}, {11, 0, 10, 10}, {0, 0, 10, 0},
	} {
		if got := clampInt(c.v, c.lo, c.hi); got != c.want {
			t.Errorf("clampInt(%d,%d,%d) = %d, want %d", c.v, c.lo, c.hi, got, c.want)
		}
	}
}

func TestTailTruncate(t *testing.T) {
	t.Parallel()
	if got := tailTruncate("short", 100); got != "short" {
		t.Errorf("tailTruncate(short, 100) = %q, want short", got)
	}
	if got := tailTruncate("abc", 0); got != "abc" {
		t.Errorf("tailTruncate(abc, 0) = %q, want abc (maxBytes<=0 unchanged)", got)
	}
	got := tailTruncate("0123456789", 4)
	if !strings.HasSuffix(got, "6789") || !strings.Contains(got, "truncated") {
		t.Errorf("tailTruncate(long, 4) = %q, want last 4 bytes + truncation banner", got)
	}
}

func TestTmuxArgBuilders(t *testing.T) {
	t.Parallel()
	if got := ensureSessionArgs("s"); !reflect.DeepEqual(got, []string{"new-session", "-d", "-s", "s", "-c", tmuxWorkspaceDir}) {
		t.Errorf("ensureSessionArgs = %v", got)
	}
	if got := sendLiteralArgs("s", "ls -la"); !reflect.DeepEqual(got, []string{"send-keys", "-t", "s", "-l", "--", "ls -la"}) {
		t.Errorf("sendLiteralArgs = %v", got)
	}
	if got := sendEnterArgs("s"); !reflect.DeepEqual(got, []string{"send-keys", "-t", "s", "Enter"}) {
		t.Errorf("sendEnterArgs = %v", got)
	}
	if got := captureArgs("s", 50); !reflect.DeepEqual(got, []string{"capture-pane", "-p", "-t", "s", "-S", "-50"}) {
		t.Errorf("captureArgs = %v", got)
	}
}

func TestDeriveSessionNameConfinedToBoundEngagement(t *testing.T) {
	cases := []struct {
		override string
		engID    int64
		want     string
	}{
		{"engagement-7", 5, "engagement-5-engagement-7"}, // cannot reach another engagement's shell
		{"msf", 5, "engagement-5-msf"},
		{"engagement-5", 5, "engagement-5"},
		{"engagement-5-msf", 5, "engagement-5-msf"},
		{"engagement-50", 5, "engagement-5-engagement-50"}, // prefix match needs the separator
		{"engagement-7", 0, "engagement-7"},                // unbound callers keep today's behaviour
	}
	for _, c := range cases {
		got, err := deriveSessionName(c.override, c.engID)
		if err != nil || got != c.want {
			t.Errorf("deriveSessionName(%q,%d) = %q,%v want %q", c.override, c.engID, got, err, c.want)
		}
	}
	if _, err := deriveSessionName(strings.Repeat("a", 60), 5); err == nil {
		t.Error("an override too long once namespaced must error")
	}
}

func TestTmuxSendRunsTheShellGateFirst(t *testing.T) {
	srv := mcp.NewServer(zap.NewNop())
	var gotTool, gotCmd string
	gate := func(_ context.Context, tool, cmd string) *toolapi.ToolResult {
		gotTool, gotCmd = tool, cmd
		return &toolapi.ToolResult{IsError: true, Content: []toolapi.Content{{Type: "text", Text: "blocked by RoE"}}}
	}
	// A docker transport that would fail if reached: the gate must stop the call first.
	registerTmuxTools(srv, sandbox.Config{Enabled: true, DockerBin: "/nonexistent/docker"}, gate, zap.NewNop())

	res, _, err := srv.CallTool(context.Background(), mcp.ToolTmuxSend, map[string]interface{}{"command": "curl http://198.51.100.9/"})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || res.Content[0].Text != "blocked by RoE" {
		t.Fatalf("tmux-send must return the gate's rejection, got %+v", res)
	}
	if gotTool != mcp.ToolTmuxSend || gotCmd != "curl http://198.51.100.9/" {
		t.Errorf("gate saw (%q,%q), want (tmux-send, the command)", gotTool, gotCmd)
	}
}
