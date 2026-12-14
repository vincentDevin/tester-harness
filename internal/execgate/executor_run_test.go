package execgate

import (
	"context"
	"errors"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"tester-harness/internal/config"
)

// shTool runs `sh -c script` and takes the script from the tool's static args.
func shTool(name, script string, allowed []int) config.ToolConfig {
	return config.ToolConfig{
		Name: name, Command: "sh", Args: []string{"-c", script}, Enabled: true,
		TouchesTarget: boolp(false), AllowedExitCodes: allowed,
	}
}

func boolp(b bool) *bool { return &b }

func TestExecuteToolExitCodes(t *testing.T) {
	skipIfNoHostEcho(t)
	e, _ := newRejectExecutor(t, []config.ToolConfig{
		shTool("allowed", "echo partial; exit 3", []int{2, 3}),
		shTool("notallowed", "echo partial; exit 4", []int{2, 3}),
		shTool("unlisted", "echo partial; exit 5", nil),
		{Name: "missing", Command: "no-such-binary-for-tests", Args: []string{"x"}, Enabled: true, TouchesTarget: boolp(false), AllowedExitCodes: []int{1}},
	})
	e.SetUntrustedBoundary(true)
	ctx := context.Background()

	res, err := e.ExecuteTool(ctx, "allowed", nil)
	if err != nil || res.IsError || strings.TrimSpace(res.Content[0].Text) != "partial" {
		t.Fatalf("allowed exit code = %+v, %v", res, err)
	}
	for _, name := range []string{"notallowed", "unlisted"} {
		res, err = e.ExecuteTool(ctx, name, nil)
		if err != nil || !res.IsError {
			t.Fatalf("%s = %+v, %v; want a failure result", name, res, err)
		}
		text := res.Content[0].Text
		if !strings.Contains(text, "Tool execution failed: exit status") || !strings.Contains(text, "partial") ||
			!strings.Contains(text, "untrusted-tool-output") {
			t.Errorf("%s text = %q", name, text)
		}
	}
	res, err = e.ExecuteTool(ctx, "missing", nil)
	if err != nil || !res.IsError || !strings.Contains(res.Content[0].Text, "Tool execution failed") {
		t.Fatalf("missing binary = %+v, %v", res, err)
	}
	if got := getExitCode(errors.New("not an exit error")); got != nil {
		t.Fatalf("getExitCode(non-exit error) = %v", *got)
	}
	if getExitCodeValue(errors.New("x")) != -1 || getExitCode(nil) != nil {
		t.Fatal("exit code helpers wrong for non-exit errors")
	}
}

func TestExecuteToolRefusesLocalRunWhenNotAllowed(t *testing.T) {
	t.Parallel()
	e, _ := newRejectExecutor(t, []config.ToolConfig{shTool("local", "echo hi", nil)})
	e.SetLocalTransportAllowed(false)

	res, err := e.ExecuteTool(context.Background(), "local", nil)
	if err != nil || !res.IsError || !strings.Contains(res.Content[0].Text, "would run on the harness host") {
		t.Fatalf("tool: %+v, %v", res, err)
	}
	res, err = e.ExecuteTool(context.Background(), "exec", map[string]any{"command": "id"})
	if err != nil || !res.IsError || !strings.Contains(res.Content[0].Text, "exec would run on the harness host") {
		t.Fatalf("exec: %+v, %v", res, err)
	}
}

func TestExecuteToolRequiresEngagementAndSignedRoE(t *testing.T) {
	t.Parallel()
	e, _ := newRejectExecutor(t, []config.ToolConfig{pingerTool(true)})
	var rules []string
	e.SetRejectionObserver(func(_ context.Context, _, rule string, _ []string, _ string) { rules = append(rules, rule) })
	e.SetRequireEngagement(true)

	res, err := e.ExecuteTool(context.Background(), "pinger", map[string]any{"target": "192.0.2.5"})
	if err != nil || !res.IsError || !strings.Contains(res.Content[0].Text, "needs an engagement") {
		t.Fatalf("unbound: %+v, %v", res, err)
	}
	if len(rules) != 1 || rules[0] != RuleNoEngagement {
		t.Fatalf("rules = %v", rules)
	}
}

func TestExecSystemCommand(t *testing.T) {
	skipIfNoHostEcho(t)
	e, _ := newRejectExecutor(t, nil)
	ctx := context.Background()

	dir := t.TempDir()
	res, err := e.ExecuteTool(ctx, "exec", map[string]any{"command": "pwd", "workdir": dir, "shell": "sh"})
	if err != nil || res.IsError || filepath.Base(strings.TrimSpace(res.Content[0].Text)) != filepath.Base(dir) {
		t.Fatalf("workdir run = %+v, %v", res, err)
	}

	e.SetUntrustedBoundary(true)
	res, err = e.ExecuteTool(ctx, "exec", map[string]any{"command": "echo oops; exit 3"})
	if err != nil || !res.IsError {
		t.Fatalf("failing command = %+v, %v", res, err)
	}
	if text := res.Content[0].Text; !strings.Contains(text, "Command execution failed: exit status 3") ||
		!strings.Contains(text, "oops") || !strings.Contains(text, "untrusted-tool-output") {
		t.Fatalf("text = %q", text)
	}

	res, err = e.ExecuteTool(ctx, "exec", map[string]any{"command": "id", "shell": "no-such-shell-for-tests"})
	if err != nil || !res.IsError || !strings.Contains(res.Content[0].Text, "Command execution failed") {
		t.Fatalf("missing shell = %+v, %v", res, err)
	}
}

var processID = regexp.MustCompile(`Process ID: (\d+)`)

func TestExecBackgroundCommand(t *testing.T) {
	skipIfNoHostEcho(t)
	e, _ := newRejectExecutor(t, nil)
	ctx := context.Background()

	res, err := e.ExecuteTool(ctx, "exec", map[string]any{"command": "true &"})
	if err != nil || res.IsError {
		t.Fatalf("background run = %+v, %v", res, err)
	}
	text := res.Content[0].Text
	m := processID.FindStringSubmatch(text)
	if m == nil || !strings.Contains(text, "Background command started") || strings.Contains(text, "inaccurate") {
		t.Fatalf("text = %q", text)
	}
	if pid, _ := strconv.Atoi(m[1]); pid <= 0 {
		t.Fatalf("pid = %q", m[1])
	}

	// A shell that prints something other than a pid falls back to the shell's own pid.
	res, err = e.ExecuteTool(ctx, "exec", map[string]any{"command": "true &", "shell": "echo"})
	if err != nil || res.IsError || !processID.MatchString(res.Content[0].Text) {
		t.Fatalf("unparsable pid = %+v, %v", res, err)
	}

	res, err = e.ExecuteTool(ctx, "exec", map[string]any{"command": "true &", "shell": "no-such-shell-for-tests"})
	if err != nil || !res.IsError || !strings.Contains(res.Content[0].Text, "Failed to start background command") {
		t.Fatalf("missing shell = %+v, %v", res, err)
	}
}

func TestQueryExecutionResultErrorPaths(t *testing.T) {
	t.Parallel()
	e := setupTestExecutor(t)
	e.SetResultStorage(memResultStorage{"r1": {tool: "nmap", text: "alpha 1\nbeta 2\nalpha 3\n"}})
	ctx := context.Background()
	q := func(args map[string]any) (bool, string) {
		t.Helper()
		res, err := e.executeQueryExecutionResult(ctx, args)
		if err != nil {
			t.Fatal(err)
		}
		return res.IsError, res.Content[0].Text
	}

	cases := []struct {
		name  string
		args  map[string]any
		isErr bool
		subs  []string
	}{
		{"missing id", map[string]any{}, true, []string{"execution_id parameter is required"}},
		{"unknown id", map[string]any{"execution_id": "nope"}, true, []string{"Query failed", "not found"}},
		{"bad filter regex", map[string]any{"execution_id": "r1", "filter": "(", "use_regex": true}, true, []string{"Filter failed", "invalid regular expression"}},
		{"bad search regex", map[string]any{"execution_id": "r1", "search": "(", "use_regex": true}, true, []string{"Search failed"}},
		{"clamped paging", map[string]any{"execution_id": "r1", "page": float64(-4), "limit": float64(9999)}, false, []string{"Page 1/1", "500 lines per page", "1: alpha 1"}},
		{"zero limit", map[string]any{"execution_id": "r1", "limit": float64(0)}, false, []string{"100 lines per page"}},
		{"no matches", map[string]any{"execution_id": "r1", "search": "gamma"}, false, []string{"No matching results found."}},
		{"filter then search", map[string]any{"execution_id": "r1", "filter": "alpha", "search": "3"}, false, []string{"1: alpha 3", "1 lines total"}},
		{"next page hint plain", map[string]any{"execution_id": "r1", "limit": float64(1), "search": "alpha", "filter": "a"}, false,
			[]string{"use page=2", `search="alpha"`, `filter="a"`}},
		{"next page hint regex", map[string]any{"execution_id": "r1", "limit": float64(1), "search": "al.*", "filter": "a.*", "use_regex": true}, false,
			[]string{"use page=2", "(regex mode)"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			isErr, text := q(tc.args)
			if isErr != tc.isErr {
				t.Fatalf("IsError = %v: %q", isErr, text)
			}
			for _, s := range tc.subs {
				if !strings.Contains(text, s) {
					t.Errorf("text missing %q:\n%s", s, text)
				}
			}
		})
	}
}

func TestSplitAndMatchLines(t *testing.T) {
	t.Parallel()
	if got := splitLines("\n\n"); got != nil {
		t.Fatalf("splitLines(blank) = %q", got)
	}
	if got := splitLines("a\nb\n\n"); len(got) != 2 {
		t.Fatalf("splitLines = %q", got)
	}
	got, err := matchLines([]string{"a1", "b2"}, `^b\d`, true)
	if err != nil || len(got) != 1 || got[0] != "b2" {
		t.Fatalf("matchLines = %q, %v", got, err)
	}
	if _, err := matchLines(nil, "[", true); err == nil {
		t.Fatal("bad regexp accepted")
	}
}

func TestRegisterToolsPublishesEnabledToolsAndAliases(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("x", 10050)
	tools := []config.ToolConfig{
		{Name: "short", Command: "echo", Enabled: true, Description: "does a thing", ShortDescription: "tiny", Aliases: []string{"old-short"}, TouchesTarget: boolp(false)},
		{Name: "nodesc", Command: "echo", Enabled: true, Description: "first line\nsecond line", TouchesTarget: boolp(false)},
		{Name: "longdesc", Command: "echo", Enabled: true, Description: long, TouchesTarget: boolp(false)},
		{Name: "longlines", Command: "echo", Enabled: true, Description: "head\n" + long, TouchesTarget: boolp(false)},
		{Name: "off", Command: "echo", Enabled: false, Description: "disabled"},
		{Name: "nmap", Command: "echo", Enabled: true, Description: "scanner", TouchesTarget: boolp(false)},
	}
	e, _ := newRejectExecutor(t, tools)
	srv := e.mcpServer
	e.RegisterTools(srv)

	got := map[string]string{}
	for _, tl := range srv.GetAllTools() {
		got[tl.Name] = tl.ShortDescription
	}
	if _, ok := got["off"]; ok {
		t.Fatal("disabled tool registered")
	}
	want := map[string]string{
		"short":     "tiny",
		"old-short": "[deprecated alias for short] tiny",
		"nodesc":    "first line\nsecond line",
		"longlines": "head",
	}
	for name, sd := range want {
		if got[name] != sd {
			t.Errorf("%s short description = %q, want %q", name, got[name], sd)
		}
	}
	if sd := got["longdesc"]; !strings.HasSuffix(sd, "...") || len(sd) != 10003 {
		t.Errorf("longdesc short description has length %d", len(sd))
	}

	e.config.ToolDescriptionMode = " Full "
	srv.ClearTools()
	e.RegisterTools(srv)
	for _, tl := range srv.GetAllTools() {
		if tl.ShortDescription != "" && !strings.HasPrefix(tl.ShortDescription, "[deprecated alias") {
			t.Errorf("full mode: %s kept short description %q", tl.Name, tl.ShortDescription)
		}
		if tl.Name == "nmap" && !strings.Contains(tl.Description, "ATT&CK techniques:") {
			t.Errorf("nmap description lacks technique mapping: %q", tl.Description)
		}
	}
}

func TestRegisteredHandlerFramesUntrustedOutput(t *testing.T) {
	skipIfNoHostEcho(t)
	e, _ := newRejectExecutor(t, []config.ToolConfig{shTool("hello", "echo hello", nil)})
	e.SetUntrustedBoundary(true)
	e.RegisterTools(e.mcpServer)

	res, _, err := e.mcpServer.CallTool(context.Background(), "hello", map[string]any{})
	if err != nil || res.IsError {
		t.Fatalf("CallTool = %+v, %v", res, err)
	}
	if text := res.Content[0].Text; !strings.Contains(text, "untrusted-tool-output tool=hello") || !strings.Contains(text, "hello") {
		t.Fatalf("output not framed: %q", text)
	}
}

func TestExecuteInternalToolDispatch(t *testing.T) {
	t.Parallel()
	e, _ := newRejectExecutor(t, []config.ToolConfig{
		{Name: "history", Command: "internal:query_execution_result", Enabled: true},
	})
	res, err := e.ExecuteTool(context.Background(), "history", map[string]any{})
	if err != nil || !res.IsError || !strings.Contains(res.Content[0].Text, "execution_id parameter is required") {
		t.Fatalf("internal tool = %+v, %v", res, err)
	}
}
