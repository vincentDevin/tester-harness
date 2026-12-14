package execgate

import (
	"context"
	"runtime"
	"strings"
	"sync"
	"testing"

	"tester-harness/internal/config"
	"tester-harness/internal/mcp"
	"tester-harness/internal/redact"
	"tester-harness/internal/sandbox"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

// newRejectExecutor builds an executor with one harmless echo-backed tool
// (sandbox.Config{} zero value dispatches in-process, no docker) so the
// rejection gates can be exercised end to end.
func newRejectExecutor(t *testing.T, tools []config.ToolConfig) (*Executor, *observer.ObservedLogs) {
	t.Helper()
	core, logs := observer.New(zapcore.DebugLevel)
	logger := zap.New(core)
	e := NewExecutor(&config.SecurityConfig{Tools: tools}, sandbox.Config{}, mcp.NewServer(logger), logger)
	return e, logs
}

// pingerTool is an echo-backed tool with a required positional target and a
// sensitive password flag, mirroring the hydra shape.
func pingerTool(enabled bool) config.ToolConfig {
	return config.ToolConfig{
		Name:    "pinger",
		Command: "echo",
		Enabled: enabled,
		Parameters: []config.ParameterConfig{
			{Name: "target", Type: "string", Required: true, Position: intp(0), Format: "positional"},
			{Name: "password", Type: "string", Flag: "-p", Format: "flag", Sensitive: true},
		},
	}
}

// skipIfNoHostEcho skips tests that actually execute the echo-backed tool in
// process. echo is a cmd.exe builtin on Windows, not a PATH executable, and
// in-process host execution is a test-only convenience (production tool runs
// happen inside the Linux sandbox), so the gate logic these tests cover is
// exercised on Unix.
func skipIfNoHostEcho(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("in-process echo execution is unavailable on Windows; covered on Unix")
	}
}

// TestExecuteToolRejectsUnknownAndDisabled pins reject path #1: a tool that
// was never configured and a tool with enabled:false are indistinguishable —
// buildToolIndex only indexes enabled tools, and ExecuteTool returns a real
// error (nil result), unlike the IsError results of the later gates
// .
func TestExecuteToolRejectsUnknownAndDisabled(t *testing.T) {
	e, _ := newRejectExecutor(t, []config.ToolConfig{pingerTool(false)})

	for _, name := range []string{"ghost", "pinger"} {
		res, err := e.ExecuteTool(context.Background(), name, map[string]interface{}{})
		if err == nil {
			t.Errorf("ExecuteTool(%q) error = nil, want not-found error (result %+v)", name, res)
			continue
		}
		if !strings.Contains(err.Error(), "not found or not enabled") {
			t.Errorf("ExecuteTool(%q) error = %q, want it to contain 'not found or not enabled'", name, err)
		}
	}
}

// TestExecuteToolRejectsMissingRequiredParams pins reject path #2: an empty
// argv from buildCommandArgs becomes an IsError tool result (NOT a Go
// error), returned before any dispatch.
func TestExecuteToolRejectsMissingRequiredParams(t *testing.T) {
	e, _ := newRejectExecutor(t, []config.ToolConfig{pingerTool(true)})

	res, err := e.ExecuteTool(context.Background(), "pinger", map[string]interface{}{})
	if err != nil {
		t.Fatalf("ExecuteTool = error %v, want IsError result", err)
	}
	if !res.IsError {
		t.Fatal("IsError = false, want true (missing required target)")
	}
	if !strings.Contains(res.Content[0].Text, "missing required parameters") {
		t.Errorf("result text = %q, want it to contain 'missing required parameters'", res.Content[0].Text)
	}
}

// TestExecuteToolRejectsExecWithoutCommand pins reject path #4: the exec
// raw-shell tool needs a non-empty command parameter; both the missing and
// the empty form return IsError before any shell runs.
func TestExecuteToolRejectsExecWithoutCommand(t *testing.T) {
	e, _ := newRejectExecutor(t, nil)

	res, err := e.ExecuteTool(context.Background(), "exec", map[string]interface{}{})
	if err != nil || !res.IsError {
		t.Fatalf("exec without command = (%+v, %v), want IsError result", res, err)
	}
	if !strings.Contains(res.Content[0].Text, "missing command parameter") {
		t.Errorf("result text = %q, want 'missing command parameter'", res.Content[0].Text)
	}

	res, err = e.ExecuteTool(context.Background(), "exec", map[string]interface{}{"command": ""})
	if err != nil || !res.IsError {
		t.Fatalf("exec with empty command = (%+v, %v), want IsError result", res, err)
	}
	if !strings.Contains(res.Content[0].Text, "command parameter cannot be empty") {
		t.Errorf("result text = %q, want 'command parameter cannot be empty'", res.Content[0].Text)
	}
}

// TestExecuteToolScopeGateRejectionMasksSecrets pins reject path #3, the
// scope gate, end to end: an out-of-scope target is rejected with
// an IsError result, the rejection observer fires with MASKED argv (the
// sensitive password never reaches the observer or any log line), and an
// in-scope call passes the gate and executes. Uses the process-global scope
// registry (no exported per-connection constructor exists), so this test
// must never run in parallel.
func TestExecuteToolScopeGateRejectionMasksSecrets(t *testing.T) {
	skipIfNoHostEcho(t)
	e, logs := newRejectExecutor(t, []config.ToolConfig{pingerTool(true)})
	tools := []config.ToolConfig{pingerTool(true)}
	e.SetRedactor(redact.New(tools))

	var (
		mu        sync.Mutex
		obsTool   string
		obsArgv   []string
		obsReason string
		obsCalls  int
	)
	var obsRule string
	e.SetRejectionObserver(func(_ context.Context, toolName, rule string, argv []string, reason string) {
		mu.Lock()
		defer mu.Unlock()
		obsCalls++
		obsTool = toolName
		obsRule = rule
		obsArgv = append([]string(nil), argv...)
		obsReason = reason
	})

	// audit B1 — scope now rides on ctx's binder instead of a process global.
	binding := sandbox.NewBinding()
	binding.Bind(1, "", "10.0.0.1", sandbox.Scope{CIDRs: []string{"10.0.0.0/24"}})
	scoped := sandbox.WithBinder(context.Background(), binding)

	const secret = "hunter2-supersecret"

	// Out of scope: rejected before dispatch, observer fired, argv masked.
	res, err := e.ExecuteTool(scoped, "pinger", map[string]interface{}{
		"target":   "192.168.99.99",
		"password": secret,
	})
	if err != nil {
		t.Fatalf("ExecuteTool = error %v, want IsError result", err)
	}
	if !res.IsError {
		t.Fatal("IsError = false, want true (out-of-scope target)")
	}
	if !strings.Contains(res.Content[0].Text, sandbox.RuleOutOfScope) {
		t.Errorf("result text = %q, want the out-of-scope rejection", res.Content[0].Text)
	}

	mu.Lock()
	if obsCalls != 1 {
		t.Fatalf("rejection observer calls = %d, want 1", obsCalls)
	}
	if obsTool != "pinger" {
		t.Errorf("observer tool = %q, want pinger", obsTool)
	}
	if obsRule != sandbox.RuleOutOfScope {
		t.Errorf("observer rule = %q, want %q", obsRule, sandbox.RuleOutOfScope)
	}
	if !strings.Contains(obsReason, "out-of-scope") {
		t.Errorf("observer reason = %q, want out-of-scope", obsReason)
	}
	argvJoined := strings.Join(obsArgv, "|")
	if strings.Contains(argvJoined, secret) {
		t.Errorf("observer argv leaked the secret: %q", argvJoined)
	}
	if !strings.Contains(argvJoined, redact.Mask) {
		t.Errorf("observer argv = %q, want the %s marker in place of the password", argvJoined, redact.Mask)
	}
	mu.Unlock()

	// No log line anywhere may carry the secret (executor masks argv/args on
	// every log site; pattern from executor_redact_test.go).
	for _, entry := range logs.All() {
		if strings.Contains(entry.Message, secret) {
			t.Fatalf("secret leaked in log message: %q", entry.Message)
		}
		for k, v := range entry.ContextMap() {
			if s, ok := v.(string); ok && strings.Contains(s, secret) {
				t.Fatalf("secret leaked in log field %q: %q", k, s)
			}
			if ss, ok := v.([]string); ok && strings.Contains(strings.Join(ss, "|"), secret) {
				t.Fatalf("secret leaked in log field %q: %v", k, ss)
			}
		}
	}

	// In scope: the gate passes and the echo-backed tool actually executes.
	res, err = e.ExecuteTool(scoped, "pinger", map[string]interface{}{
		"target": "10.0.0.5",
	})
	if err != nil {
		t.Fatalf("in-scope ExecuteTool = error %v, want success", err)
	}
	if res.IsError {
		t.Fatalf("in-scope IsError = true (text %q), want successful echo run", res.Content[0].Text)
	}
	if !strings.Contains(res.Content[0].Text, "10.0.0.5") {
		t.Errorf("echo output = %q, want it to contain the target", res.Content[0].Text)
	}
}
