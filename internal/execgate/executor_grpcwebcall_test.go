package execgate

import (
	"strings"
	"testing"

	"tester-harness/internal/config"
	"tester-harness/internal/redact"
	"tester-harness/internal/sandbox"
)

// loadGRPCWebCall loads the shipped tools/grpc-web-call.yaml, so the tests pin
// the real wrapper.
func loadGRPCWebCall(t *testing.T) *config.ToolConfig {
	t.Helper()
	tool, err := config.LoadToolFromFile("../../tools/grpc-web-call.yaml")
	if err != nil {
		t.Fatalf("load grpc-web-call.yaml: %v", err)
	}
	return tool
}

// grpc-web-call runs grpc-probe's web-call mode, its flags ahead of the
// host:port and method operands: web-call parses flags with Go's flag
// package, which stops at the first operand.
func TestGRPCWebCallArgv(t *testing.T) {
	t.Parallel()
	e := setupTestExecutor(t)
	tool := loadGRPCWebCall(t)
	for _, c := range []struct {
		args map[string]any
		want string
	}{
		{map[string]any{"target": "api.example.com:443", "method": "pkg.v1.Svc/Get"},
			"web-call|-timeout=30s|-max-messages=100|api.example.com:443|pkg.v1.Svc/Get"},
		{map[string]any{"target": "198.51.100.10:8080", "method": "pkg.v1.Svc/Get", "plaintext": true, "text": true,
			"data_base64": "CgNib2I=", "timeout": 5.0},
			"web-call|-plaintext|-text|-data-base64|CgNib2I=|-timeout=5s|-max-messages=100|198.51.100.10:8080|pkg.v1.Svc/Get"},
		{map[string]any{"target": "api.example.com:443", "method": "pkg.v1.Svc/Get", "protoset": "api.protoset", "data": `{"id":"1"}`,
			"cert": "c.pem", "key": "c.key", "cacert": "ca.pem", "headers": "x-tenant: a\nx-trace: b", "max_messages": 5.0},
			`web-call|-cert|c.pem|-key|c.key|-cacert|ca.pem|-header|x-tenant: a|-header|x-trace: b|-protoset|api.protoset|-data|{"id":"1"}|-timeout=30s|-max-messages=5|api.example.com:443|pkg.v1.Svc/Get`},
	} {
		if got := joinArgv(e.buildCommandArgs(tool.Name, tool, c.args)); got != c.want {
			t.Errorf("argv = %q\nwant  %q", got, c.want)
		}
	}
	for name, args := range map[string]map[string]any{
		"no target": {"method": "pkg.v1.Svc/Get"}, "no method": {"target": "api.example.com:443"},
	} {
		if got := e.buildCommandArgs(tool.Name, tool, args); len(got) != 0 {
			t.Errorf("%s: argv = %q, want none", name, joinArgv(got))
		}
	}
	for name, args := range map[string]map[string]any{
		"a call longer than 300 s": {"timeout": 301.0}, "more than 1000 messages": {"max_messages": 1001.0},
	} {
		if err := paramBounds(tool, args); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
}

// grpc-web-call may change state on the target, so a high-risk approval
// policy holds it; the target it names is what the scope gate checks.
func TestGRPCWebCallIsHighRiskAndScoped(t *testing.T) {
	t.Parallel()
	if !sandbox.IsHighRiskTool("grpc-web-call") {
		t.Fatal("grpc-web-call must be high risk")
	}
	e := setupTestExecutor(t)
	argv := e.buildCommandArgs("grpc-web-call", loadGRPCWebCall(t), map[string]any{"target": "198.51.100.10:443", "method": "pkg.v1.Svc/Get"})
	scope := sandbox.Scope{CIDRs: []string{"198.51.100.0/24"}, RequireApproval: &sandbox.ApprovalRules{HighRisk: true}}
	if d := scope.NeedsApproval(sandbox.Request{Tool: "grpc-web-call", Argv: argv}); !d.RequiresApproval {
		t.Errorf("under a high-risk approval policy it was not held: %+v", d)
	}
	if err := scope.Allow(argv); err != nil {
		t.Errorf("an in-scope target was refused: %v", err)
	}
	if err := (sandbox.Scope{CIDRs: []string{"203.0.113.0/24"}}).Allow(argv); err == nil || !strings.Contains(err.Error(), "198.51.100.10") {
		t.Errorf("an out-of-scope target = %v", err)
	}
}

// Header values are masked in the recorded argv; the operands stay.
func TestGRPCWebCallHeaderRedaction(t *testing.T) {
	t.Parallel()
	e := setupTestExecutor(t)
	tool := loadGRPCWebCall(t)
	argv := e.buildCommandArgs(tool.Name, tool, map[string]any{"target": "api.example.com:443", "method": "pkg.v1.Svc/Get",
		"headers": "authorization: Bearer s3cr3t-t0ken"})
	masked := joinArgv(redact.New([]config.ToolConfig{*tool}).MaskArgv(tool.Name, argv))
	if strings.Contains(masked, "s3cr3t-t0ken") || !strings.Contains(masked, "-header|"+redact.Mask) || !strings.Contains(masked, "pkg.v1.Svc/Get") {
		t.Errorf("recorded argv = %q", masked)
	}
}
