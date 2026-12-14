package execgate

import (
	"strings"
	"testing"

	"tester-harness/internal/config"
	"tester-harness/internal/redact"
	"tester-harness/internal/sandbox"
)

func loadH2Tool(t *testing.T, name string) *config.ToolConfig {
	t.Helper()
	tool, err := config.LoadToolFromFile("../../tools/" + name + ".yaml")
	if err != nil {
		t.Fatalf("load %s.yaml: %v", name, err)
	}
	return tool
}

func TestH2ProbeIsFixedAndLowRisk(t *testing.T) {
	e := setupTestExecutor(t)
	tool := loadH2Tool(t, "h2-probe")
	argv := e.buildCommandArgs(tool.Name, tool, map[string]any{"target": "api.example.com:443", "plaintext": true})
	if got, want := joinArgv(argv), "-plaintext|-timeout|30|api.example.com:443"; got != want {
		t.Fatalf("probe argv = %q, want %q", got, want)
	}
	for _, param := range tool.Parameters {
		if param.Name == "method" || param.Name == "path" || param.Name == "headers" || param.Name == "body_base64" || param.Name == "streams" {
			t.Errorf("fixed h2-probe exposes request parameter %q", param.Name)
		}
	}
	if sandbox.IsHighRiskTool(tool.Name) {
		t.Fatal("fixed h2-probe must remain low-risk")
	}
	if err := (sandbox.Scope{CIDRs: []string{"198.51.100.0/24"}}).Allow(argv); err == nil {
		t.Fatal("out-of-scope hostname unexpectedly passed scope gate")
	}
}

func TestH2RequestArgvScopeAndApproval(t *testing.T) {
	e := setupTestExecutor(t)
	tool := loadH2Tool(t, "h2-request")
	args := map[string]any{
		"target": "198.51.100.10:443", "method": "PATCH", "path": "/v1/item",
		"plaintext": true, "headers": "x-test: one\nx-trace: two", "trailers": "x-end: done",
		"body_base64": "AQID", "streams": 2, "timeout": 7,
	}
	argv := e.buildCommandArgs(tool.Name, tool, args)
	want := "request|-plaintext|-method|PATCH|-path|/v1/item|-header|x-test: one|-header|x-trace: two|-trailer|x-end: done|-body-base64|AQID|-streams|2|-timeout|7|198.51.100.10:443"
	if got := joinArgv(argv); got != want {
		t.Fatalf("request argv = %q, want %q", got, want)
	}
	if !sandbox.IsHighRiskTool(tool.Name) {
		t.Fatal("h2-request must be high-risk")
	}
	scope := sandbox.Scope{CIDRs: []string{"198.51.100.0/24"}, RequireApproval: &sandbox.ApprovalRules{HighRisk: true}}
	if err := scope.Allow(argv); err != nil {
		t.Fatalf("in-scope target refused: %v", err)
	}
	if decision := scope.NeedsApproval(sandbox.Request{Tool: tool.Name, Argv: argv}); !decision.RequiresApproval {
		t.Fatalf("high-risk request was not held for approval: %+v", decision)
	}
	if err := (sandbox.Scope{CIDRs: []string{"203.0.113.0/24"}}).Allow(argv); err == nil {
		t.Fatal("out-of-scope target passed scope gate")
	}
	for name, args := range map[string]map[string]any{
		"too many streams": {"streams": 11},
		"timeout too long": {"timeout": 301},
	} {
		if err := paramBounds(tool, args); err == nil {
			t.Errorf("%s passed parameter bounds", name)
		}
	}
}

func TestH2RequestSensitiveInputsAreRedacted(t *testing.T) {
	t.Parallel()
	e := setupTestExecutor(t)
	tool := loadH2Tool(t, "h2-request")
	argv := e.buildCommandArgs(tool.Name, tool, map[string]any{
		"target": "api.example.com:443", "method": "POST", "path": "/v1",
		"headers": "authorization: Bearer h2-secret", "trailers": "x-token: trailer-secret", "body_base64": "body-secret",
	})
	masked := joinArgv(redact.New([]config.ToolConfig{*tool}).MaskArgv(tool.Name, argv))
	for _, secret := range []string{"h2-secret", "trailer-secret", "body-secret"} {
		if strings.Contains(masked, secret) {
			t.Errorf("recorded argv leaked %q: %s", secret, masked)
		}
	}
	for _, marker := range []string{"-header|" + redact.Mask, "-trailer|" + redact.Mask, "-body-base64|" + redact.Mask} {
		if !strings.Contains(masked, marker) {
			t.Errorf("recorded argv %q does not contain %q", masked, marker)
		}
	}
}
