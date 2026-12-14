package builtin

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"go.uber.org/zap"

	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
)

// tmuxToolsFakeDocker writes an executable that stands in for the docker CLI
// fronting the sandbox. Any invocation whose arguments contain failOn exits 1
// with stderrMsg; capture-pane prints a fixed pane. Returns the binary and the
// log of received argument lines.
//
// Tests that call it must not run in parallel: a process forked by a parallel
// test can inherit the script's open write descriptor, and Linux then refuses
// to execute it ("text file busy").
func tmuxToolsFakeDocker(t *testing.T, failOn, stderrMsg string) (bin, logPath string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake docker is a POSIX shell script")
	}
	dir := t.TempDir()
	logPath = filepath.Join(dir, "calls.log")
	bin = filepath.Join(dir, "docker")
	script := "#!/bin/sh\n" +
		"echo \"$*\" >> '" + logPath + "'\n" +
		"case \"$*\" in\n"
	if failOn != "" {
		msgPath := filepath.Join(dir, "stderr.txt")
		if err := os.WriteFile(msgPath, []byte(stderrMsg+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		script += "  *\"" + failOn + "\"*) cat '" + msgPath + "' >&2; exit 1;;\n"
	}
	script += "  *capture-pane*) printf 'pane line\\n';;\n" +
		"esac\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, logPath
}

//nolint:revive // test helper groups the fixture arguments before context
func tmuxToolsCall(t *testing.T, bin, tool string, args map[string]interface{}, ctx context.Context) (string, bool) {
	t.Helper()
	srv := mcp.NewServer(zap.NewNop())
	registerTmuxTools(srv, sandbox.Config{Enabled: true, DockerBin: bin}, nil, zap.NewNop())
	res, _, err := srv.CallTool(ctx, tool, args)
	if err != nil {
		t.Fatal(err)
	}
	return res.Content[0].Text, res.IsError
}

func TestTmuxToolsRefuseWithoutSandbox(t *testing.T) {
	t.Parallel()
	srv := mcp.NewServer(zap.NewNop())
	registerTmuxTools(srv, sandbox.Config{}, nil, zap.NewNop())
	for _, tool := range []string{mcp.ToolTmuxSend, mcp.ToolTmuxCapture} {
		res, _, err := srv.CallTool(context.Background(), tool, map[string]interface{}{"command": "id"})
		if err != nil {
			t.Fatal(err)
		}
		if !res.IsError || !strings.Contains(res.Content[0].Text, "require the sandbox") {
			t.Errorf("%s without sandbox = %+v", tool, res)
		}
	}
}

func TestTmuxToolsArgumentValidation(t *testing.T) {
	t.Parallel()
	bin := "/nonexistent/docker"
	if text, isErr := tmuxToolsCall(t, bin, mcp.ToolTmuxSend, map[string]interface{}{"command": "  "}, context.Background()); !isErr || !strings.Contains(text, "Missing `command`") {
		t.Errorf("blank command = %q", text)
	}
	if text, isErr := tmuxToolsCall(t, bin, mcp.ToolTmuxSend, map[string]interface{}{"command": "id", "session": "-bad"}, context.Background()); !isErr || !strings.Contains(text, "invalid session name") {
		t.Errorf("bad session (send) = %q", text)
	}
	if text, isErr := tmuxToolsCall(t, bin, mcp.ToolTmuxCapture, map[string]interface{}{"session": "has space"}, context.Background()); !isErr || !strings.Contains(text, "invalid session name") {
		t.Errorf("bad session (capture) = %q", text)
	}
}

func TestTmuxToolsTransportFailureIsReported(t *testing.T) {
	t.Parallel()
	missing := filepath.Join(t.TempDir(), "no-such-docker")
	text, isErr := tmuxToolsCall(t, missing, mcp.ToolTmuxSend, map[string]interface{}{"command": "id"}, context.Background())
	if !isErr || !strings.Contains(text, "failed to open session") || !strings.Contains(text, "agent-main") {
		t.Errorf("send with missing docker = %q", text)
	}
	text, isErr = tmuxToolsCall(t, missing, mcp.ToolTmuxCapture, nil, context.Background())
	if !isErr || !strings.Contains(text, "capture of \"agent-main\" failed") {
		t.Errorf("capture with missing docker = %q", text)
	}
}

func TestTmuxSendHappyPathWithEngagementSession(t *testing.T) {
	bin, logPath := tmuxToolsFakeDocker(t, "", "")
	ctx, err := sandbox.BindEngagement(context.Background(), 7, "", "app.example.com", []byte(`{}`), sandbox.EngagementState{})
	if err != nil {
		t.Fatal(err)
	}
	text, isErr := tmuxToolsCall(t, bin, mcp.ToolTmuxSend, map[string]interface{}{
		"command": "whoami", "wait_ms": float64(0), "capture_lines": float64(5000), "session": "msf",
	}, ctx)
	if isErr {
		t.Fatalf("send = %q", text)
	}
	var out struct {
		Session string `json:"session"`
		Sent    string `json:"sent"`
		Enter   bool   `json:"enter"`
		Lines   int    `json:"lines"`
		Output  string `json:"output"`
	}
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatal(err)
	}
	if out.Session != "engagement-7-msf" || out.Sent != "whoami" || !out.Enter || out.Lines != 2000 || !strings.Contains(out.Output, "pane line") {
		t.Errorf("send result = %+v", out)
	}
	logged, _ := os.ReadFile(logPath)
	for _, want := range []string{"new-session -d -s engagement-7-msf", "send-keys -t engagement-7-msf -l -- whoami", "send-keys -t engagement-7-msf Enter", "capture-pane -p -t engagement-7-msf -S -2000"} {
		if !strings.Contains(string(logged), want) {
			t.Errorf("docker calls missing %q:\n%s", want, logged)
		}
	}

	// enter=false skips Enter; the wait path runs with a short delay.
	text, isErr = tmuxToolsCall(t, bin, mcp.ToolTmuxSend, map[string]interface{}{"command": "y", "enter": false, "wait_ms": float64(1)}, context.Background())
	if isErr || !strings.Contains(text, `"enter": false`) || !strings.Contains(text, "agent-main") {
		t.Errorf("enter=false send = %q", text)
	}
}

func TestTmuxSendFailurePaths(t *testing.T) {
	for _, c := range []struct{ failOn, want string }{
		{"new-session", "failed to open session"},
		{"-l", "failed to send to"},
		{"Enter", "failed to send Enter to"},
		{"capture-pane", "sent ok but capture"},
	} {
		bin, _ := tmuxToolsFakeDocker(t, c.failOn, "boom from tmux")
		text, isErr := tmuxToolsCall(t, bin, mcp.ToolTmuxSend, map[string]interface{}{"command": "id", "wait_ms": float64(0)}, context.Background())
		if !isErr || !strings.Contains(text, c.want) || !strings.Contains(text, "boom from tmux") {
			t.Errorf("fail on %q = %q", c.failOn, text)
		}
	}
	// An existing session is not an error.
	bin, _ := tmuxToolsFakeDocker(t, "new-session", "duplicate session: agent-main")
	if text, isErr := tmuxToolsCall(t, bin, mcp.ToolTmuxSend, map[string]interface{}{"command": "id", "wait_ms": float64(0)}, context.Background()); isErr {
		t.Errorf("duplicate session must be tolerated, got %q", text)
	}
}

func TestTmuxCaptureResults(t *testing.T) {
	bin, _ := tmuxToolsFakeDocker(t, "", "")
	text, isErr := tmuxToolsCall(t, bin, mcp.ToolTmuxCapture, map[string]interface{}{"lines": float64(10)}, context.Background())
	if isErr || !strings.Contains(text, "pane line") || !strings.Contains(text, `"lines": 10`) {
		t.Errorf("capture = %q", text)
	}
	for _, msg := range []string{"can't find session: agent-main", "no server running on /tmp/tmux-0/default"} {
		bin, _ := tmuxToolsFakeDocker(t, "capture-pane", msg)
		text, isErr := tmuxToolsCall(t, bin, mcp.ToolTmuxCapture, nil, context.Background())
		if !isErr || !strings.Contains(text, "run tmux-send first") {
			t.Errorf("capture with %q = %q", msg, text)
		}
	}
	bin, _ = tmuxToolsFakeDocker(t, "capture-pane", "weird failure")
	if text, isErr := tmuxToolsCall(t, bin, mcp.ToolTmuxCapture, nil, context.Background()); !isErr || !strings.Contains(text, "capture of \"agent-main\" failed: weird failure") {
		t.Errorf("generic capture failure = %q", text)
	}
}

func TestTmuxErrAndSandboxOverride(t *testing.T) {
	t.Parallel()
	if got := tmuxErr("  oops \n", errors.New("x")); got != "oops" {
		t.Errorf("tmuxErr(stderr) = %q", got)
	}
	if got := tmuxErr("", errors.New("exit status 1")); got != "exit status 1" {
		t.Errorf("tmuxErr(err) = %q", got)
	}
	if got := tmuxErr("", nil); got != "tmux command failed" {
		t.Errorf("tmuxErr(none) = %q", got)
	}
	def := sandbox.Config{Enabled: true, ContainerName: "default"}
	if got := engagementSandbox(context.Background(), def); got.ContainerName != "default" {
		t.Errorf("engagementSandbox default = %+v", got)
	}
	over := sandbox.WithConfig(context.Background(), sandbox.Config{Enabled: true, ContainerName: "override"})
	if got := engagementSandbox(over, def); got.ContainerName != "override" {
		t.Errorf("engagementSandbox override = %+v", got)
	}
}
