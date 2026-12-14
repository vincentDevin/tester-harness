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
	"tester-harness/internal/sandbox"
	"tester-harness/internal/testkit/pgtest"
)

// TestSetupRecordsEngagementToolRuns checks that a finished tool call bound to
// an engagement is recorded in tool_runs with its output stored as evidence,
// and that an unbound call is not.
func TestSetupRecordsEngagementToolRuns(t *testing.T) {
	dsn := pgtest.Acquire(t)
	evidenceDir := t.TempDir()
	t.Setenv("EVIDENCE_DIR", evidenceDir)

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

	authID := testAuthorizationID(t, dsn)
	res, _, err := h.Server.CallTool(ctx, mcp.ToolStartEngagement, map[string]any{"name": "runs", "target": "example.com", "authorization_id": float64(authID)})
	if err != nil || res == nil || res.IsError {
		t.Fatalf("start_engagement: res=%+v err=%v", res, err)
	}
	var started struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal([]byte(res.Content[0].Text), &started); err != nil || started.ID == 0 {
		t.Fatalf("parse engagement id from %q: %v", res.Content[0].Text, err)
	}

	const secret = "s3cr3t-token-value"
	if _, _, err := h.Server.CallTool(ctx, mcp.ToolListObjectives, map[string]any{"api_key": secret}); err != nil {
		t.Fatalf("unbound list_objectives: %v", err)
	}
	bound, err := sandbox.BindEngagement(ctx, started.ID, "", "example.com", nil, sandbox.EngagementState{})
	if err != nil {
		t.Fatalf("bind engagement: %v", err)
	}
	if _, _, err := h.Server.CallTool(bound, mcp.ToolListObjectives, map[string]any{"engagement_id": started.ID, "api_key": secret}); err != nil {
		t.Fatalf("bound list_objectives: %v", err)
	}

	pool, err := pgdb.New(ctx, dsn, zap.NewNop())
	if err != nil {
		t.Fatalf("open pool: %v", err)
	}
	defer pool.Close()
	runs, err := pgdb.NewToolRuns(pool).ListForEngagement(ctx, started.ID, 0)
	if err != nil {
		t.Fatalf("list tool runs: %v", err)
	}
	if len(runs) != 1 {
		t.Fatalf("tool runs for engagement = %d, want 1 (only the bound call): %+v", len(runs), runs)
	}
	run := runs[0]
	if run.ToolName != mcp.ToolListObjectives || run.ExitCode == nil || *run.ExitCode != 0 {
		t.Errorf("run = (%s, exit=%v), want (%s, 0)", run.ToolName, run.ExitCode, mcp.ToolListObjectives)
	}
	args, _ := json.Marshal(run.Args)
	if strings.Contains(string(args), secret) {
		t.Errorf("recorded args leak the credential: %s", args)
	}
	if run.StdoutAddress == "" {
		t.Fatal("run has no evidence address for its output")
	}
	var blobs int
	_ = filepath.Walk(evidenceDir, func(_ string, fi os.FileInfo, err error) error {
		if err == nil && !fi.IsDir() {
			blobs++
		}
		return nil
	})
	if blobs == 0 {
		t.Errorf("no evidence blob written under %s", evidenceDir)
	}
}
