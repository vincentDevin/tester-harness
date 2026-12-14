package execgate

import (
	"strings"
	"testing"

	"tester-harness/internal/config"
	"tester-harness/internal/redact"
	"tester-harness/internal/sandbox"
)

// loadGRPCCall loads the shipped tools/grpc-call.yaml so the test pins the real
// wrapper, not a hand-built copy.
func loadGRPCCall(t *testing.T) *config.ToolConfig {
	t.Helper()
	tool, err := config.LoadToolFromFile("../../tools/grpc-call.yaml")
	if err != nil {
		t.Fatalf("load grpc-call.yaml: %v", err)
	}
	return tool
}

// TestGRPCCallArgvOrder pins the argv grpc-call builds. The load-bearing property
// is that every flag (-plaintext/-insecure/-H/-d) lands BEFORE the host:port and
// method operands: grpcurl parses flags with Go's flag package, which stops at
// the first operand, so a flag after host:port is silently misread. target/method
// are at positions 1 and 2 (never 0) precisely so the executor emits the flags
// ahead of them. `data` defaults to `{}` so -d is always present (grpcurl would
// otherwise block reading the request from stdin).
func TestGRPCCallArgvOrder(t *testing.T) {
	e := setupTestExecutor(t)
	tool := loadGRPCCall(t)

	const target = "api.example.com:443"
	const method = "pkg.v1.Service/Method"

	tests := []struct {
		name string
		args map[string]interface{}
		want string
	}{
		{
			name: "default sends an empty body over TLS",
			args: map[string]interface{}{"target": target, "method": method},
			want: "-d|{}|-max-time|30|api.example.com:443|pkg.v1.Service/Method",
		},
		{
			name: "plaintext flag precedes the operands",
			args: map[string]interface{}{"target": target, "method": method, "plaintext": true},
			want: "-plaintext|-d|{}|-max-time|30|api.example.com:443|pkg.v1.Service/Method",
		},
		{
			name: "insecure flag precedes the operands",
			args: map[string]interface{}{"target": target, "method": method, "insecure": true},
			want: "-insecure|-d|{}|-max-time|30|api.example.com:443|pkg.v1.Service/Method",
		},
		{
			name: "explicit JSON body overrides the default",
			args: map[string]interface{}{"target": target, "method": method, "data": `{"id":"1"}`},
			want: `-d|{"id":"1"}|-max-time|30|api.example.com:443|pkg.v1.Service/Method`,
		},
		{
			name: "a single header emits one -H before -d",
			args: map[string]interface{}{"target": target, "method": method, "headers": "authorization: Bearer tok"},
			want: "-H|authorization: Bearer tok|-d|{}|-max-time|30|api.example.com:443|pkg.v1.Service/Method",
		},
		{
			name: "newline-delimited headers each emit their own -H",
			args: map[string]interface{}{"target": target, "method": method, "headers": "authorization: Bearer tok\nx-tenant: acme"},
			want: "-H|authorization: Bearer tok|-H|x-tenant: acme|-d|{}|-max-time|30|api.example.com:443|pkg.v1.Service/Method",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := e.buildCommandArgs(tool.Name, tool, tt.args)
			if joinArgv(got) != tt.want {
				t.Errorf("argv = %q, want %q", joinArgv(got), tt.want)
			}
		})
	}
}

// TestGRPCCallMissingOperandFailsClosed confirms both required operands gate the
// run: a missing target OR a missing method yields an empty argv (the executor's
// refuse-to-run signal), so the wrapper can never invoke grpcurl without both.
func TestGRPCCallMissingOperandFailsClosed(t *testing.T) {
	e := setupTestExecutor(t)
	tool := loadGRPCCall(t)

	cases := map[string]map[string]interface{}{
		"no target": {"method": "pkg.v1.Service/Method"},
		"no method": {"target": "api.example.com:443"},
		"neither":   {},
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			if got := e.buildCommandArgs(tool.Name, tool, args); len(got) != 0 {
				t.Errorf("argv = %q, want empty", joinArgv(got))
			}
		})
	}
}

// TestGRPCCallScopeGate asserts the built argv's host:port is what the scope gate
// matches on: an in-scope target passes and an out-of-scope one is refused by
// name. Scope.Allow scans the whole argv, so the flags, body and method are
// ignored and only the host:port drives the decision.
func TestGRPCCallScopeGate(t *testing.T) {
	e := setupTestExecutor(t)
	tool := loadGRPCCall(t)

	argv := e.buildCommandArgs(tool.Name, tool, map[string]interface{}{
		"target": "198.51.100.10:50051", "method": "pkg.v1.Service/Method", "plaintext": true,
	})

	if err := (sandbox.Scope{CIDRs: []string{"198.51.100.0/24"}}).Allow(argv); err != nil {
		t.Errorf("in-scope target refused: %v", err)
	}

	err := (sandbox.Scope{CIDRs: []string{"203.0.113.0/24"}}).Allow(argv)
	if err == nil {
		t.Fatalf("out-of-scope target allowed, want refusal")
	}
	if !strings.Contains(err.Error(), "out-of-scope") || !strings.Contains(err.Error(), "198.51.100.10") {
		t.Errorf("refusal = %q, want it to name the out-of-scope host:port", err)
	}
}

// TestGRPCCallIsHighRiskAndApprovalGated confirms grpc-call is classified high
// risk (so an engagement's high-risk approval policy holds it for an operator),
// while the recon-only gRPC tools are not.
func TestGRPCCallIsHighRiskAndApprovalGated(t *testing.T) {
	if !sandbox.IsHighRiskTool("grpc-call") {
		t.Error("grpc-call must be high risk")
	}
	for _, recon := range []string{"grpc-reflect", "grpc-probe"} {
		if sandbox.IsHighRiskTool(recon) {
			t.Errorf("%s is recon-only and must NOT be high risk", recon)
		}
	}

	e := setupTestExecutor(t)
	argv := e.buildCommandArgs("grpc-call", loadGRPCCall(t), map[string]interface{}{
		"target": "api.example.com:443", "method": "pkg.v1.Service/Method",
	})

	scope := sandbox.Scope{RequireApproval: &sandbox.ApprovalRules{HighRisk: true}}
	if d := scope.NeedsApproval(sandbox.Request{Tool: "grpc-call", Argv: argv}); !d.RequiresApproval {
		t.Errorf("grpc-call under a high-risk approval policy: RequiresApproval=false, want true (%+v)", d)
	}
	if d := scope.NeedsApproval(sandbox.Request{Tool: "grpc-reflect", Argv: argv}); d.RequiresApproval {
		t.Errorf("grpc-reflect must not be held by the high-risk policy (%+v)", d)
	}
}

// TestGRPCCallHeaderRedaction confirms credential-bearing headers are scrubbed in
// the recorded argv: the redactor, built from the shipped config, masks the value
// after every -H (headers is marked sensitive) so a bearer token is never logged,
// while the request body and operands remain visible for the audit trail.
func TestGRPCCallHeaderRedaction(t *testing.T) {
	e := setupTestExecutor(t)
	tool := loadGRPCCall(t)

	argv := e.buildCommandArgs(tool.Name, tool, map[string]interface{}{
		"target":  "api.example.com:443",
		"method":  "pkg.v1.Service/Method",
		"headers": "authorization: Bearer s3cr3t-t0ken",
		"data":    `{"id":"1"}`,
	})

	masked := joinArgv(redact.New([]config.ToolConfig{*tool}).MaskArgv(tool.Name, argv))

	if strings.Contains(masked, "s3cr3t-t0ken") {
		t.Errorf("recorded argv leaked the header token: %q", masked)
	}
	if !strings.Contains(masked, "-H|"+redact.Mask) {
		t.Errorf("header value not masked in %q", masked)
	}
	// The body and operands stay visible — only the header value is a secret.
	for _, want := range []string{`-d|{"id":"1"}`, "api.example.com:443", "pkg.v1.Service/Method"} {
		if !strings.Contains(masked, want) {
			t.Errorf("recorded argv %q dropped %q", masked, want)
		}
	}
}
