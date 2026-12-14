package execgate

import (
	"context"
	"strings"
	"testing"

	"go.uber.org/zap"

	"tester-harness/internal/config"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
)

// sandboxedExecutor runs its tools in the sandbox (never started here).
func sandboxedExecutor(t *testing.T, tools ...config.ToolConfig) *Executor {
	t.Helper()
	cfg := &config.SecurityConfig{Tools: tools}
	return NewExecutor(cfg, sandbox.Config{Enabled: true}, mcp.NewServer(zap.NewNop()), zap.NewNop())
}

func TestWorkspacePath(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"api.protoset":                  "api.protoset",
		"./schemas/../api.protoset":     "api.protoset",
		"protos/v1/api.proto":           "protos/v1/api.proto",
		"/workspace/certs/client.pem":   "/workspace/certs/client.pem",
		"/workspace/./a//b.protoset":    "/workspace/a/b.protoset",
		"dir/..hidden/x.proto":          "dir/..hidden/x.proto",
		"/workspace/home/../x.protoset": "/workspace/x.protoset",
	} {
		if got, err := workspacePath(in); err != nil || got != want {
			t.Errorf("workspacePath(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{
		"../etc/passwd", "..", ".", "a/../../b", "/etc/passwd", "/workspace", "/workspace/../etc/shadow", "/workspacex/a",
		"-protoset", "--import-path=/", "a\x00b", "a\rb", "a\x7fb",
	} {
		if got, err := workspacePath(bad); err == nil {
			t.Errorf("workspacePath(%q) = %q, want a refusal", bad, got)
		}
	}
}

func TestWorkspacePathsCleansAndRefuses(t *testing.T) {
	t.Parallel()
	tool := &config.ToolConfig{Name: "t", Parameters: []config.ParameterConfig{
		{Name: "one", Type: paramWorkspacePath, Flag: "-one", Format: "flag"},
		{Name: "many", Type: paramWorkspacePath, Flag: "-many", Format: "repeated-flag", Delimiter: "\n"},
		{Name: "semis", Type: paramWorkspacePath, Flag: "-s", Format: "repeated-flag"},
		{Name: "other", Type: "string"},
	}}
	e := sandboxedExecutor(t)
	ctx := context.Background()

	in := map[string]any{"one": "./a.protoset", "many": "x.proto\n\n ./y/../z.proto \n", "semis": "a;b", "other": "../not-a-path"}
	got, err := e.workspacePaths(ctx, tool, in)
	if err != nil || got["one"] != "a.protoset" || got["many"] != "x.proto\nz.proto" || got["semis"] != "a;b" || got["other"] != "../not-a-path" {
		t.Fatalf("cleaned = %v, %v", got, err)
	}
	if in["one"] != "./a.protoset" {
		t.Error("the caller's arguments were changed")
	}
	if got, err := e.workspacePaths(ctx, tool, map[string]any{"other": "x"}); err != nil || got["other"] != "x" {
		t.Errorf("no workspace path = %v, %v", got, err)
	}

	for name, args := range map[string]map[string]any{
		"leaves the workspace": {"one": "../../etc/shadow"},
		"one of many leaves":   {"many": "ok.proto\n/etc/passwd"},
		"names nothing":        {"many": "\n \n"},
		"not a string":         {"one": 7.0},
		"a flag":               {"one": "-insecure"},
	} {
		if _, err := e.workspacePaths(ctx, tool, args); err == nil {
			t.Errorf("%s: taken", name)
		}
	}

	host := NewExecutor(&config.SecurityConfig{}, sandbox.Config{}, mcp.NewServer(zap.NewNop()), zap.NewNop())
	if _, err := host.workspacePaths(ctx, tool, map[string]any{"one": "a.protoset"}); err == nil || !strings.Contains(err.Error(), "harness host") {
		t.Errorf("a workspace path on the host = %v", err)
	}
}

// A call whose workspace path leaves the workspace is refused before
// anything runs.
func TestExecuteToolRefusesAPathOutOfTheWorkspace(t *testing.T) {
	t.Parallel()
	tool := config.ToolConfig{Name: "reader", Command: "cat", Enabled: true, Parameters: []config.ParameterConfig{
		{Name: "file", Type: paramWorkspacePath, Required: true, Position: new(int), Format: "positional"},
	}}
	e := sandboxedExecutor(t, tool)
	res, err := e.ExecuteTool(context.Background(), "reader", map[string]any{"file": "/etc/shadow"})
	if err != nil || res == nil || !res.IsError || !strings.Contains(res.Content[0].Text, "outside the workspace") {
		t.Fatalf("result = %+v, %v", res, err)
	}
	if schema := e.buildInputSchema(&tool); schema["properties"].(map[string]any)["file"].(map[string]any)["type"] != "string" {
		t.Errorf("a workspace path is a string to the caller: %v", schema)
	}
}

// The shipped gRPC wrappers take schemas from the workspace, as flags ahead
// of the host:port operand.
func TestGRPCSchemaArgv(t *testing.T) {
	t.Parallel()
	e := setupTestExecutor(t)
	reflect := loadGRPCReflect(t)
	call, err := config.LoadToolFromFile("../../tools/grpc-call.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		tool *config.ToolConfig
		args map[string]any
		want string
	}{
		{reflect, map[string]any{"target": "api.example.com:443", "protoset": "a.protoset\nb.protoset"},
			"-protoset|a.protoset|-protoset|b.protoset|api.example.com:443|list"},
		{reflect, map[string]any{"target": "api.example.com:443", "proto": "api.proto", "import_path": "protos\nthird_party", "mode": "describe", "symbol": "pkg.v1.Svc"},
			"-proto|api.proto|-import-path|protos|-import-path|third_party|api.example.com:443|describe|pkg.v1.Svc"},
		{reflect, map[string]any{"target": "api.example.com:443", "plaintext": true, "protoset_out": "api.protoset"},
			"-plaintext|-protoset-out|api.protoset|api.example.com:443|list"},
		{call, map[string]any{"target": "api.example.com:443", "method": "pkg.v1.Svc/Get", "protoset": "api.protoset"},
			"-d|{}|-max-time|30|-protoset|api.protoset|api.example.com:443|pkg.v1.Svc/Get"},
	} {
		if got := joinArgv(e.buildCommandArgs(c.tool.Name, c.tool, c.args)); got != c.want {
			t.Errorf("%s argv = %q, want %q", c.tool.Name, got, c.want)
		}
	}
}

// A numeric parameter outside its bounds is refused before anything runs,
// and the bounds are in the tool's schema.
func TestParamBounds(t *testing.T) {
	t.Parallel()
	low, high := 1.0, 300.0
	tool := config.ToolConfig{Name: "bounded", Command: "true", Enabled: true, Parameters: []config.ParameterConfig{
		{Name: "secs", Type: "int", Min: &low, Max: &high, Flag: "-t", Format: "flag"},
		{Name: "free", Type: "int", Flag: "-f", Format: "flag"},
	}}
	for _, ok := range []any{1.0, 300.0, 30, " 45 ", nil} {
		if err := paramBounds(&tool, map[string]any{"secs": ok, "free": 1e9}); err != nil {
			t.Errorf("secs %v: %v", ok, err)
		}
	}
	for bad, want := range map[any]string{0.0: "under its minimum", 301: "over its maximum", "abc": "must be a number", true: "must be a number"} {
		if err := paramBounds(&tool, map[string]any{"secs": bad}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("secs %v = %v, want %q", bad, err, want)
		}
	}
	e := sandboxedExecutor(t, tool)
	if res, err := e.ExecuteTool(context.Background(), "bounded", map[string]any{"secs": 900.0}); err != nil || !res.IsError ||
		!strings.Contains(res.Content[0].Text, "over its maximum") {
		t.Errorf("an out-of-bounds call = %+v, %v", res, err)
	}
	prop := e.buildInputSchema(&tool)["properties"].(map[string]any)["secs"].(map[string]any)
	if prop["minimum"] != 1.0 || prop["maximum"] != 300.0 {
		t.Errorf("schema = %v", prop)
	}
}

// The gRPC wrappers take a client certificate, its key and a CA from the
// workspace, and grpc-call bounds a call, a stream included.
func TestGRPCMutualTLSArgv(t *testing.T) {
	t.Parallel()
	e := setupTestExecutor(t)
	call, err := config.LoadToolFromFile("../../tools/grpc-call.yaml")
	if err != nil {
		t.Fatal(err)
	}
	args := map[string]any{"target": "api.example.com:443", "method": "pkg.v1.Svc/Watch", "cert": "certs/client.pem",
		"key": "certs/client.key", "cacert": "certs/ca.pem", "data": `{"id":1}{"id":2}`, "max_time": 120.0}
	want := `-cert|certs/client.pem|-key|certs/client.key|-cacert|certs/ca.pem|-d|{"id":1}{"id":2}|-max-time|120|api.example.com:443|pkg.v1.Svc/Watch`
	if got := joinArgv(e.buildCommandArgs(call.Name, call, args)); got != want {
		t.Errorf("argv = %q\nwant  %q", got, want)
	}
	reflect := loadGRPCReflect(t)
	if got := joinArgv(e.buildCommandArgs(reflect.Name, reflect, map[string]any{"target": "api.example.com:443", "cert": "c.pem", "key": "c.key"})); got != "-cert|c.pem|-key|c.key|api.example.com:443|list" {
		t.Errorf("grpc-reflect argv = %q", got)
	}
	probe, err := config.LoadToolFromFile("../../tools/grpc-probe.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if got := joinArgv(e.buildCommandArgs(probe.Name, probe, map[string]any{"target": "api.example.com:443", "cert": "c.pem", "key": "c.key", "cacert": "ca.pem"})); got != "api.example.com:443|-cert=c.pem|-key=c.key|-cacert=ca.pem" {
		t.Errorf("grpc-probe argv = %q", got)
	}
	if err := paramBounds(call, map[string]any{"max_time": 301.0}); err == nil {
		t.Error("grpc-call ran for longer than 300 seconds")
	}
}
