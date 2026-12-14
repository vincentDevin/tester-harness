package execgate

import (
	"strings"
	"testing"

	"tester-harness/internal/config"
	"tester-harness/internal/redact"
	"tester-harness/internal/sandbox"
)

func loadGRPCFuzz(t *testing.T) *config.ToolConfig {
	t.Helper()
	tool, err := config.LoadToolFromFile("../../tools/grpc-fuzz.yaml")
	if err != nil {
		t.Fatalf("load grpc-fuzz.yaml: %v", err)
	}
	return tool
}

func TestGRPCFuzzArgvAndBounds(t *testing.T) {
	t.Parallel()
	e := setupTestExecutor(t)
	tool := loadGRPCFuzz(t)
	for _, c := range []struct {
		args map[string]any
		want string
	}{
		{map[string]any{"target": "api.example.com:443", "method": "pkg.v1.Svc/Get"},
			"fuzz|-iterations=50|-delay-ms=100|-timeout=10s|-max-time=300s|-seed=1|api.example.com:443|pkg.v1.Svc/Get"},
		{map[string]any{"target": "198.51.100.10:8080", "method": "pkg.v1.Svc/Get", "plaintext": true, "web": true, "text": true,
			"data_base64": "CgNib2I=", "iterations": 5.0, "delay_ms": 0.0, "timeout": 5.0, "max_time": 60.0, "seed": 9.0},
			"fuzz|-plaintext|-web|-text|-data-base64|CgNib2I=|-iterations=5|-delay-ms=0|-timeout=5s|-max-time=60s|-seed=9|198.51.100.10:8080|pkg.v1.Svc/Get"},
		{map[string]any{"target": "api.example.com:443", "method": "pkg.v1.Svc/Get", "protoset": "api.protoset", "data": `{"id":"1"}`,
			"cert": "client.pem", "key": "client.key", "cacert": "ca.pem", "headers": "x-tenant: a\nauthorization: Bearer secret"},
			`fuzz|-cert|client.pem|-key|client.key|-cacert|ca.pem|-protoset|api.protoset|-data|{"id":"1"}|-header|x-tenant: a|-header|authorization: Bearer secret|-iterations=50|-delay-ms=100|-timeout=10s|-max-time=300s|-seed=1|api.example.com:443|pkg.v1.Svc/Get`},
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
		"more than 500 iterations": {"iterations": 501.0}, "more than 300 seconds": {"max_time": 301.0},
		"request timeout past 300 seconds": {"timeout": 301.0}, "negative delay": {"delay_ms": -1.0},
		"delay past 300 seconds": {"delay_ms": 300001.0}, "zero iterations": {"iterations": 0.0},
	} {
		if err := paramBounds(tool, args); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
}

func TestGRPCFuzzIsHighRiskAndScoped(t *testing.T) {
	t.Parallel()
	if !sandbox.IsHighRiskTool("grpc-fuzz") {
		t.Fatal("grpc-fuzz must be high risk")
	}
	e := setupTestExecutor(t)
	argv := e.buildCommandArgs("grpc-fuzz", loadGRPCFuzz(t), map[string]any{"target": "198.51.100.10:443", "method": "pkg.v1.Svc/Get"})
	scope := sandbox.Scope{CIDRs: []string{"198.51.100.0/24"}, RequireApproval: &sandbox.ApprovalRules{HighRisk: true}}
	if d := scope.NeedsApproval(sandbox.Request{Tool: "grpc-fuzz", Argv: argv}); !d.RequiresApproval {
		t.Errorf("under a high-risk approval policy it was not held: %+v", d)
	}
	if err := scope.Allow(argv); err != nil {
		t.Errorf("an in-scope target was refused: %v", err)
	}
	if err := (sandbox.Scope{CIDRs: []string{"203.0.113.0/24"}}).Allow(argv); err == nil || !strings.Contains(err.Error(), "198.51.100.10") {
		t.Errorf("an out-of-scope target = %v", err)
	}
}

func TestGRPCFuzzHeaderRedaction(t *testing.T) {
	t.Parallel()
	e := setupTestExecutor(t)
	tool := loadGRPCFuzz(t)
	argv := e.buildCommandArgs(tool.Name, tool, map[string]any{"target": "api.example.com:443", "method": "pkg.v1.Svc/Get",
		"headers": "authorization: Bearer disposable-secret"})
	masked := joinArgv(redact.New([]config.ToolConfig{*tool}).MaskArgv(tool.Name, argv))
	if strings.Contains(masked, "disposable-secret") || !strings.Contains(masked, "-header|"+redact.Mask) || !strings.Contains(masked, "pkg.v1.Svc/Get") {
		t.Errorf("recorded argv = %q", masked)
	}
}
