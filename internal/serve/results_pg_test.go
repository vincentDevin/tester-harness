package serve

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/testkit/pgtest"
	"tester-harness/internal/toolapi"
)

// TestSetupQueriesStoredResults checks that query_execution_result pages,
// searches and filters the stored output of an engagement-bound call, that
// redacted content stays redacted, and that an unknown execution is a tool
// error.
func TestSetupQueriesStoredResults(t *testing.T) {
	dsn := pgtest.Acquire(t)
	t.Setenv("EVIDENCE_DIR", t.TempDir())

	dir := t.TempDir()
	def, err := os.ReadFile(filepath.Join("..", "..", "tools", "query-execution-result.yaml"))
	if err != nil {
		t.Fatalf("read tool definition: %v", err)
	}
	writeFile(t, filepath.Join(dir, "tools", "query-execution-result.yaml"), string(def))
	cfgPath := filepath.Join(dir, "config.yaml")
	writeFile(t, cfgPath, fmt.Sprintf("database:\n  dsn: %q\nsecurity:\n  tools_dir: tools\n", dsn))

	h, err := Setup(context.Background(), cfgPath)
	if err != nil {
		t.Fatalf("Setup: %v", err)
	}
	t.Cleanup(h.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	lines := make([]string, 0, 250)
	for i := 1; i <= 250; i++ {
		line := fmt.Sprintf("row %03d: %d/tcp open", i, 1000+i)
		if i == 137 {
			line = "row 137: password=hunter2 found in banner"
		}
		lines = append(lines, line)
	}
	output := strings.Join(lines, "\n") + "\n"
	h.Server.RegisterTool(toolapi.Tool{Name: "emit_rows", InputSchema: map[string]any{"type": "object"}},
		func(context.Context, map[string]any) (*toolapi.ToolResult, error) {
			return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: output}}}, nil
		})

	var started struct {
		ID int64 `json:"id"`
	}
	authID := testAuthorizationID(t, dsn)
	text := callText(t, h, mcp.ToolStartEngagement, map[string]any{"name": "paging", "target": "example.com", "authorization_id": float64(authID)})
	if err := json.Unmarshal([]byte(text), &started); err != nil || started.ID == 0 {
		t.Fatalf("parse engagement id from %q: %v", text, err)
	}
	bound, err := sandbox.BindEngagement(ctx, started.ID, "", "example.com", nil, sandbox.EngagementState{})
	if err != nil {
		t.Fatalf("bind engagement: %v", err)
	}
	if _, _, err := h.Server.CallTool(bound, "emit_rows", map[string]any{"engagement_id": started.ID}); err != nil {
		t.Fatalf("emit_rows: %v", err)
	}
	runs, err := toolRunsFor(ctx, dsn, started.ID)
	if err != nil || len(runs) != 1 || runs[0].ExecutionID == "" {
		t.Fatalf("tool runs = %+v, %v; want one run with an execution id", runs, err)
	}
	execID := runs[0].ExecutionID

	query := func(args map[string]any) (string, bool) {
		t.Helper()
		args["execution_id"] = execID
		res, _, err := h.Server.CallTool(ctx, "query_execution_result", args)
		if err != nil || res == nil || len(res.Content) == 0 {
			t.Fatalf("query_execution_result(%v): res=%+v err=%v", args, res, err)
		}
		return res.Content[0].Text, res.IsError
	}

	page, isErr := query(map[string]any{"page": float64(2), "limit": float64(100)})
	if isErr || !strings.Contains(page, "Page 2/3") || !strings.Contains(page, "250 lines total") ||
		!strings.Contains(page, "101: row 101:") || strings.Contains(page, "row 201:") ||
		!strings.Contains(page, "Tool: emit_rows") {
		t.Errorf("page 2:\n%s", page)
	}
	if strings.Contains(page, "hunter2") || !strings.Contains(page, "row 137:") {
		t.Errorf("stored output is not redacted:\n%s", page)
	}

	found, isErr := query(map[string]any{"search": "1250/tcp"})
	if isErr || !strings.Contains(found, "1 lines total") || !strings.Contains(found, "row 250:") {
		t.Errorf("plain search:\n%s", found)
	}
	found, isErr = query(map[string]any{"search": `^row 0(0[1-9]|10):`, "use_regex": true})
	if isErr || !strings.Contains(found, "10 lines total") {
		t.Errorf("regex search:\n%s", found)
	}
	filtered, isErr := query(map[string]any{"filter": "row 2", "search": "/tcp open", "limit": float64(500)})
	if isErr || !strings.Contains(filtered, "51 lines total") {
		t.Errorf("filter then search:\n%s", filtered)
	}

	execID = "no-such-execution"
	if msg, isErr := query(map[string]any{}); !isErr || !strings.Contains(msg, "no stored output") {
		t.Errorf("unknown execution: isErr=%v %q", isErr, msg)
	}
}

func toolRunsFor(ctx context.Context, dsn string, engagementID int64) ([]pgdb.ToolRun, error) {
	pool, err := pgdb.New(ctx, dsn, zap.NewNop())
	if err != nil {
		return nil, err
	}
	defer pool.Close()
	return pgdb.NewToolRuns(pool).ListForEngagement(ctx, engagementID, 0)
}
