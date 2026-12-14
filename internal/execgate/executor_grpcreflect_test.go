package execgate

import (
	"strings"
	"testing"

	"tester-harness/internal/config"
	"tester-harness/internal/sandbox"
)

// loadGRPCReflect loads the shipped tools/grpc-reflect.yaml so the test pins the
// real wrapper, not a hand-built copy.
func loadGRPCReflect(t *testing.T) *config.ToolConfig {
	t.Helper()
	tool, err := config.LoadToolFromFile("../../tools/grpc-reflect.yaml")
	if err != nil {
		t.Fatalf("load grpc-reflect.yaml: %v", err)
	}
	return tool
}

// TestGRPCReflectArgvOrder pins the argv grpc-reflect builds. The load-bearing
// property is that -plaintext/-insecure land BEFORE the host:port operand:
// grpcurl parses flags with Go's flag package, which stops at the first operand,
// so a flag after host:port is silently misread as a service name. The target is
// at position 1 (not 0) precisely so the executor emits the flags ahead of it.
func TestGRPCReflectArgvOrder(t *testing.T) {
	e := setupTestExecutor(t)
	tool := loadGRPCReflect(t)

	tests := []struct {
		name string
		args map[string]interface{}
		want string
	}{
		{
			name: "default lists services over TLS",
			args: map[string]interface{}{"target": "api.example.com:443"},
			want: "api.example.com:443|list",
		},
		{
			name: "plaintext flag precedes the target",
			args: map[string]interface{}{"target": "198.51.100.10:50051", "plaintext": true},
			want: "-plaintext|198.51.100.10:50051|list",
		},
		{
			name: "insecure flag precedes the target",
			args: map[string]interface{}{"target": "api.example.com:443", "insecure": true},
			want: "-insecure|api.example.com:443|list",
		},
		{
			name: "list a service's methods via symbol",
			args: map[string]interface{}{"target": "api.example.com:443", "symbol": "pkg.v1.Service"},
			want: "api.example.com:443|list|pkg.v1.Service",
		},
		{
			name: "describe a method symbol",
			args: map[string]interface{}{"target": "api.example.com:443", "mode": "describe", "symbol": "pkg.v1.Service/Method"},
			want: "api.example.com:443|describe|pkg.v1.Service/Method",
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

// TestGRPCReflectMissingTargetFailsClosed confirms the required target gate: no
// target yields an empty argv (the executor's refuse-to-run signal), so the
// wrapper can never run grpcurl without a host:port.
func TestGRPCReflectMissingTargetFailsClosed(t *testing.T) {
	e := setupTestExecutor(t)
	tool := loadGRPCReflect(t)

	if got := e.buildCommandArgs(tool.Name, tool, map[string]interface{}{}); len(got) != 0 {
		t.Errorf("argv with no target = %q, want empty", joinArgv(got))
	}
}

// TestGRPCReflectScopeGate asserts the built argv's host:port is what the scope
// gate matches on: an in-scope target passes and an out-of-scope one is refused.
// Scope.Allow scans the whole argv, so the flags and the verb are ignored and
// only the host:port drives the decision.
func TestGRPCReflectScopeGate(t *testing.T) {
	e := setupTestExecutor(t)
	tool := loadGRPCReflect(t)

	argv := e.buildCommandArgs(tool.Name, tool, map[string]interface{}{
		"target": "198.51.100.10:50051", "plaintext": true,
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
