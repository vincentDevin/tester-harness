package serve

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/mcp"
	"tester-harness/internal/testkit/pgtest"
)

// TestSetupPersistsToolExecutions drives tool calls through the Setup
// composition and checks each one lands in tool_executions with its final
// status, with credentials masked before they reach the database.
func TestSetupPersistsToolExecutions(t *testing.T) {
	t.Parallel()
	dsn := pgtest.Acquire(t)

	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("database:\n  dsn: \""+dsn+"\"\n"), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	h, err := Setup(context.Background(), cfgPath)
	if err != nil {
		t.Fatalf("Setup: %v", err)
	}
	t.Cleanup(h.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	const secret = "s3cr3t-token-value"
	_, okID, err := h.Server.CallTool(ctx, mcp.ToolListObjectives, map[string]any{"api_key": secret})
	if err != nil {
		t.Fatalf("list_objectives: %v", err)
	}
	res, failID, err := h.Server.CallTool(ctx, mcp.ToolGetEngagement, map[string]any{})
	if err != nil {
		t.Fatalf("get_engagement: %v", err)
	}
	if res == nil || !res.IsError {
		t.Fatalf("get_engagement without id: want an error result, got %+v", res)
	}

	pool, err := pgdb.New(ctx, dsn, zap.NewNop())
	if err != nil {
		t.Fatalf("open pool: %v", err)
	}
	defer pool.Close()
	store := pgdb.NewToolExecutions(pool)

	ok, err := store.GetToolExecution(ctx, okID)
	if err != nil {
		t.Fatalf("load successful execution: %v", err)
	}
	if ok.ToolName != mcp.ToolListObjectives || ok.Status != "completed" || ok.EndTime == nil {
		t.Errorf("successful execution = (%s, %s, end=%v), want (%s, completed, set)", ok.ToolName, ok.Status, ok.EndTime, mcp.ToolListObjectives)
	}
	args, _ := json.Marshal(ok.Arguments)
	if strings.Contains(string(args), secret) {
		t.Errorf("stored arguments leak the credential: %s", args)
	}

	failed, err := store.GetToolExecution(ctx, failID)
	if err != nil {
		t.Fatalf("load failed execution: %v", err)
	}
	if failed.Status != "failed" || failed.Error == "" {
		t.Errorf("failed execution = (%s, %q), want (failed, non-empty error)", failed.Status, failed.Error)
	}

	stats, err := store.LoadToolStats(ctx)
	if err != nil {
		t.Fatalf("load stats: %v", err)
	}
	if st := stats[mcp.ToolGetEngagement]; st == nil || st.TotalCalls != 1 || st.FailedCalls != 1 {
		t.Errorf("get_engagement stats = %+v, want 1 call, 1 failed", st)
	}
}
