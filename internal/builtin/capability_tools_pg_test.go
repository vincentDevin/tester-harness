package builtin

import (
	"context"
	"encoding/json"
	"testing"

	"go.uber.org/zap"

	"tester-harness/internal/capability"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/mcp"
	"tester-harness/internal/testkit/pgtest"
)

func TestCapabilityToolsStageListAndGet(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	t.Cleanup(pool.Close)
	engagements := pgdb.NewEngagements(pool)
	engagements.SetTargets(pgdb.NewTargets(pool))
	eng, err := engagements.Start(ctx, pgdb.Engagement{Name: "cap-tools", Target: "app.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO harness.engagement_outcomes
		(engagement_id, target, findings_by_disposition, findings_by_severity, attempts, scope_coverage, cost)
		VALUES ($1, 'app.example.com', '{}', '{}', '{}', '{}', '{}')`, eng.ID); err != nil {
		t.Fatal(err)
	}
	store := pgdb.NewCapabilityRevisions(pool)
	svc := capability.NewService(store, capability.NewRegistry(nil), nil)
	srv := mcp.NewServer(zap.NewNop())
	registerCapabilityTools(srv, svc)

	res, _, err := srv.CallTool(ctx, mcp.ToolStageCapabilityRevision, map[string]any{
		"kind": "skill", "name": "web-recon", "content": map[string]any{"content": "# Recon"},
		"engagement_id": eng.ID, "rationale": "closed outcome",
	})
	if err != nil || res.IsError {
		t.Fatalf("stage: %v %+v", err, res)
	}
	var staged capability.Revision
	if err := json.Unmarshal([]byte(res.Content[0].Text), &staged); err != nil {
		t.Fatalf("parse stage: %v", err)
	}
	if staged.ID == 0 || staged.Status != capability.StatusStaged || staged.Kind != capability.KindSkill {
		t.Fatalf("staged = %+v", staged)
	}

	// String content that is one JSON object is accepted; immutable content is refused.
	res, _, err = srv.CallTool(ctx, mcp.ToolStageCapabilityRevision, map[string]any{
		"kind": "prompt", "name": "triage", "content": `{"content":"prefer verified"}`,
		"engagement_id": eng.ID,
	})
	if err != nil || res.IsError {
		t.Fatalf("stage string content: %v %+v", err, res)
	}
	for _, bad := range []map[string]any{
		{"kind": "prompt", "name": "triage", "content": map[string]any{"content": "x", "roe": map[string]any{"x": 1}}, "engagement_id": eng.ID},
		{"kind": "scope", "name": "all", "content": map[string]any{}, "engagement_id": eng.ID},
		{"kind": "prompt", "name": "triage", "content": 42, "engagement_id": eng.ID},
		{"kind": "prompt", "name": "triage", "content": "not-json", "engagement_id": eng.ID},
		{"kind": "prompt", "name": "triage", "content": map[string]any{"content": "x"}},
	} {
		res, _, err = srv.CallTool(ctx, mcp.ToolStageCapabilityRevision, bad)
		if err != nil || !res.IsError {
			t.Errorf("stage %+v = %+v, %v; want refusal", bad, res, err)
		}
	}

	res, _, err = srv.CallTool(ctx, mcp.ToolListCapabilityRevisions, map[string]any{"status": capability.StatusStaged, "limit": 5})
	if err != nil || res.IsError {
		t.Fatalf("list: %v %+v", err, res)
	}
	var listed struct {
		Revisions []capability.Revision `json:"revisions"`
		Count     int                   `json:"count"`
		Active    []capability.Active   `json:"active"`
	}
	if err := json.Unmarshal([]byte(res.Content[0].Text), &listed); err != nil {
		t.Fatal(err)
	}
	if listed.Count != 2 || len(listed.Revisions) != 2 || listed.Active == nil {
		t.Errorf("listed = %+v", listed)
	}

	res, _, err = srv.CallTool(ctx, mcp.ToolGetCapabilityRevision, map[string]any{"id": staged.ID})
	if err != nil || res.IsError {
		t.Fatalf("get: %v %+v", err, res)
	}
	var got capability.Revision
	if err := json.Unmarshal([]byte(res.Content[0].Text), &got); err != nil || got.ID != staged.ID {
		t.Errorf("get = %+v, %v", got, err)
	}
	if res, _, _ = srv.CallTool(ctx, mcp.ToolGetCapabilityRevision, map[string]any{}); !res.IsError {
		t.Error("get without id succeeded")
	}
	if res, _, _ = srv.CallTool(ctx, mcp.ToolGetCapabilityRevision, map[string]any{"id": 999999}); !res.IsError {
		t.Error("get of unknown id succeeded")
	}

	registerCapabilityTools(nil, svc)
	registerCapabilityTools(srv, nil)
}
