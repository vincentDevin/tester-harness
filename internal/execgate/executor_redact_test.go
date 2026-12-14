package execgate

import (
	"context"
	"strings"
	"testing"

	"tester-harness/internal/config"
	"tester-harness/internal/mcp"
	"tester-harness/internal/redact"
	"tester-harness/internal/sandbox"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

// TestExecuteSystemCommandMasksSecretsInLogs verifies the raw-shell exec path
// runs maskText over the command (and output) before logging. The
// command is logged at the start of executeSystemCommand regardless of whether
// it executes, so a credential shape in it must be redacted. Before the fix the
// exec path logged verbatim while every other executor path masked.
func TestExecuteSystemCommandMasksSecretsInLogs(t *testing.T) {
	core, logs := observer.New(zapcore.DebugLevel)
	logger := zap.New(core)

	mcpServer := mcp.NewServer(logger)
	cfg := &config.SecurityConfig{Tools: []config.ToolConfig{}}
	executor := NewExecutor(cfg, sandbox.Config{}, mcpServer, logger)
	executor.SetRedactor(redact.New(nil)) // pattern-based; needs no tool config

	const secret = "supersecretvalue123"
	// "token: <secret>" is a credential shape MaskText scrubs.
	_, _ = executor.executeSystemCommand(context.Background(), map[string]interface{}{
		"command": `echo "token: ` + secret + `"`,
	})

	for _, entry := range logs.All() {
		if strings.Contains(entry.Message, secret) {
			t.Fatalf("secret leaked in log message: %q", entry.Message)
		}
		for k, v := range entry.ContextMap() {
			if s, ok := v.(string); ok && strings.Contains(s, secret) {
				t.Fatalf("secret leaked in log field %q: %q", k, s)
			}
		}
	}
}
