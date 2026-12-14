package builtin

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/execgate"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/secretvault"
	"tester-harness/internal/toolapi"
)

func testSecretVault(t *testing.T, pool *pgdb.Pool) *secretvault.Service {
	t.Helper()
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	v, err := secretvault.New(pgdb.NewCapturedSecrets(pool), key, "test-key", zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestCapturedSecretTools(t *testing.T) {
	t.Parallel()
	pool := covAPool(t)
	vault := testSecretVault(t, pool)
	srv := mcp.NewServer(zap.NewNop())
	queue := &fakeApprovalQueue{decision: pgdb.ApprovalApproved}
	registerSecretVaultTools(secretDeps{server: srv, vault: vault, approval: execgate.OperatorApproval{Gate: queue, Timeout: time.Second, Poll: time.Millisecond}, logger: zap.NewNop()})
	registerSecretVaultTools(secretDeps{server: mcp.NewServer(zap.NewNop()), vault: nil, logger: zap.NewNop()})

	bound, eng := covABound(t, pool, "secret-tools", "app.example.com", `{"hostnames":["app.example.com"]}`)
	if text, isErr := covACall(t, srv, context.Background(), mcp.ToolCaptureSecret, map[string]any{
		"kind": secretvault.KindPassword, "label": "login", "secret": "hunter2",
	}); !isErr || !strings.Contains(text, "No active engagement") {
		t.Errorf("unbound capture = %v %q", isErr, text)
	}
	const secretValue = "hunter2-super-secret-value"
	text, isErr := covACall(t, srv, bound, mcp.ToolCaptureSecret, map[string]any{
		"kind": secretvault.KindPassword, "label": "admin login", "secret": secretValue, "source": "shell history",
	})
	if isErr || strings.Contains(text, secretValue) {
		t.Fatalf("capture = %v %q", isErr, text)
	}
	var rec map[string]any
	if err := json.Unmarshal([]byte(text), &rec); err != nil {
		t.Fatal(err)
	}
	if rec["kind"] != secretvault.KindPassword || rec["label"] != "admin login" || rec["status"] != secretvault.StatusActive || rec["id"] == nil {
		t.Errorf("capture result = %v", rec)
	}
	id := int64(rec["id"].(float64))
	// The ciphertext is stored; the plaintext is not.
	store := pgdb.NewCapturedSecrets(pool)
	sealed, err := store.Get(bound, id)
	if err != nil || len(sealed.Ciphertext) == 0 || strings.Contains(string(sealed.Ciphertext), secretValue) {
		t.Fatalf("sealed = %+v, %v", sealed, err)
	}
	if text, isErr := covACall(t, srv, bound, mcp.ToolCaptureSecret, map[string]any{
		"kind": "spaceship", "label": "x", "secret": "v",
	}); !isErr || !strings.Contains(text, "unknown secret kind") {
		t.Errorf("bad kind = %v %q", isErr, text)
	}
	if text, isErr := covACall(t, srv, bound, mcp.ToolListCapturedSecrets, map[string]any{"kind": secretvault.KindPassword}); isErr ||
		strings.Contains(text, secretValue) || !strings.Contains(text, "admin login") {
		t.Errorf("list = %v %q", isErr, text)
	}
	// Use without a signed RoE is refused.
	if text, isErr := covACall(t, srv, bound, mcp.ToolUseCapturedSecret, map[string]any{
		"secret_id": float64(id), "command": "echo " + secretvault.Placeholder,
	}); !isErr || !strings.Contains(text, "signed Rules of Engagement") {
		t.Errorf("use without RoE = %v %q", isErr, text)
	}
	// Bind a signed RoE in force.
	if b := sandbox.BinderFromContext(bound); b != nil {
		b.SetRoE(sandbox.RoERef{RoEID: 1, SignoffID: 1})
	}
	// The command must carry the placeholder.
	if text, isErr := covACall(t, srv, bound, mcp.ToolUseCapturedSecret, map[string]any{
		"secret_id": float64(id), "command": "echo no-placeholder",
	}); !isErr || !strings.Contains(text, secretvault.Placeholder) {
		t.Errorf("use without placeholder = %v %q", isErr, text)
	}
	// A denied approval refuses, and the secret is still not exposed.
	denied := mcp.NewServer(zap.NewNop())
	deniedQueue := &fakeApprovalQueue{decision: pgdb.ApprovalDenied}
	registerSecretVaultTools(secretDeps{server: denied, vault: vault, approval: execgate.OperatorApproval{Gate: deniedQueue, Timeout: time.Second, Poll: time.Millisecond}, logger: zap.NewNop()})
	if text, isErr := covACall(t, denied, bound, mcp.ToolUseCapturedSecret, map[string]any{
		"secret_id": float64(id), "command": "echo " + secretvault.Placeholder,
	}); !isErr || !strings.Contains(text, "operator approval") || strings.Contains(text, secretValue) {
		t.Errorf("denied use = %v %q", isErr, text)
	}
	// An approved use runs the nested exec tool; its result is masked.
	ran := false
	srv.RegisterTool(toolapi.Tool{Name: "exec"}, func(_ context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		ran = true
		if !strings.Contains(stringArg(args["command"]), secretvault.Placeholder) {
			t.Errorf("nested exec command = %v, want placeholder", args["command"])
		}
		return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: "command output: " + secretValue}}}, nil
	})
	text, isErr = covACall(t, srv, bound, mcp.ToolUseCapturedSecret, map[string]any{
		"secret_id": float64(id), "command": "echo " + secretvault.Placeholder,
	})
	if isErr || !ran || strings.Contains(text, secretValue) || !strings.Contains(text, "[REDACTED]") {
		t.Fatalf("approved use = %v ran=%v %q", isErr, ran, text)
	}
	if len(queue.requests) == 0 || strings.Contains(queue.requests[len(queue.requests)-1].Reason, secretValue) {
		t.Errorf("approval request leaked or missing: %+v", queue.requests)
	}
	// The use event is on the chain without the value.
	var used int
	if err := pool.QueryRow(context.Background(), `SELECT count(*) FROM harness.activity_events
		WHERE engagement_id = $1 AND event_type = $2 AND payload::text NOT LIKE '%'||$3||'%'`, eng.ID, "captured_secret_used", secretValue).Scan(&used); err != nil || used != 1 {
		t.Errorf("used events = %d, %v", used, err)
	}
	// Close-out zeroises the secret and records destruction.
	report, err := vault.DestroyAll(context.Background(), eng.ID)
	if err != nil || report.Total != 1 || report.Destroyed != 1 || report.Outstanding != 0 {
		t.Errorf("DestroyAll = %+v, %v", report, err)
	}
	if after, _ := store.Get(context.Background(), id); after.Status != secretvault.StatusDestroyed || len(after.Ciphertext) != 0 {
		t.Errorf("after close-out = %+v", after)
	}
}

func TestCapturedSecretToolsRefusalsAndEmptyLists(t *testing.T) {
	t.Parallel()
	pool := covAPool(t)
	vault := testSecretVault(t, pool)
	srv := mcp.NewServer(zap.NewNop())
	registerSecretVaultTools(secretDeps{server: srv, vault: vault, approval: execgate.OperatorApproval{}, logger: zap.NewNop()})
	bound, _ := covABound(t, pool, "secret-empty", "app.example.com", `{"hostnames":["app.example.com"]}`)
	if text, isErr := covACall(t, srv, bound, mcp.ToolListCapturedSecrets, nil); isErr || !strings.Contains(text, `"items": []`) {
		t.Errorf("empty list = %v %q", isErr, text)
	}
	if text, isErr := covACall(t, srv, context.Background(), mcp.ToolListCapturedSecrets, nil); !isErr || !strings.Contains(text, "No active engagement") {
		t.Errorf("unbound list = %v %q", isErr, text)
	}
	b := sandbox.BinderFromContext(bound)
	b.SetRoE(sandbox.RoERef{RoEID: 1})
	if text, isErr := covACall(t, srv, bound, mcp.ToolUseCapturedSecret, map[string]any{"secret_id": float64(1), "command": "echo " + secretvault.Placeholder}); !isErr || !strings.Contains(text, "available") {
		t.Errorf("unknown secret = %v %q", isErr, text)
	}
	if text, isErr := covACall(t, srv, bound, mcp.ToolUseCapturedSecret, map[string]any{"secret_id": "x", "command": "echo " + secretvault.Placeholder}); !isErr || !strings.Contains(text, "positive integer") {
		t.Errorf("bad id = %v %q", isErr, text)
	}
	// No approval queue means no use, even with a signed RoE.
	sec, err := vault.Capture(context.Background(), secretvault.CaptureInput{EngagementID: 1, Kind: secretvault.KindToken, Label: "t", Value: "v"})
	if err != nil {
		t.Fatal(err)
	}
	if text, isErr := covACall(t, srv, bound, mcp.ToolUseCapturedSecret, map[string]any{"secret_id": float64(sec.ID), "command": "echo " + secretvault.Placeholder}); !isErr || !strings.Contains(text, "no approval queue") {
		t.Errorf("no approval queue = %v %q", isErr, text)
	}
	// Nil vault tools report configuration errors.
	bare := mcp.NewServer(zap.NewNop())
	registerSecretVaultTools(secretDeps{server: bare, vault: nil, logger: zap.NewNop()})
	for _, tool := range []string{mcp.ToolCaptureSecret, mcp.ToolListCapturedSecrets, mcp.ToolUseCapturedSecret} {
		if text, isErr := covACall(t, bare, bound, tool, map[string]any{}); !isErr || !strings.Contains(text, "require Postgres") {
			t.Errorf("nil vault %s = %v %q", tool, isErr, text)
		}
	}
}
