package builtin

import (
	"context"
	"testing"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/execgate"
	"tester-harness/internal/mcp"
	"tester-harness/internal/testkit/pgtest"

	"go.uber.org/zap"
)

// TestEngagementToolsLifecycle exercises start/get/finish against a real Postgres
// through the MCP server. Deps are passed nil where the handlers guard them
// (sessions/bus/roleToolsFor/authorizations) and requireAuthorization=false, so a
// plain engagement starts without citing an authorization. Skips under -short.
func TestEngagementToolsLifecycle(t *testing.T) {
	t.Parallel()
	dsn := pgtest.Acquire(t)
	ctx := context.Background()
	pool, err := pgdb.New(ctx, dsn, zap.NewNop())
	if err != nil {
		t.Fatalf("postgres.New: %v", err)
	}
	t.Cleanup(pool.Close)

	srv := mcp.NewServer(zap.NewNop())
	registerEngagementTools(srv, nil, pool, nil, nil, nil, false, false, execgate.OperatorApproval{}, nil, zap.NewNop())

	// start
	res, _, err := srv.CallTool(ctx, mcp.ToolStartEngagement,
		map[string]interface{}{"name": "ACME pentest", "target": "acme.example"})
	if err != nil {
		t.Fatalf("start_engagement: %v", err)
	}
	if res.IsError {
		t.Fatalf("start_engagement IsError: %s", res.Content[0].Text)
	}
	var started map[string]interface{}
	mustJSONInto(t, res.Content[0].Text, &started)
	if started["name"] != "ACME pentest" || started["target"] != "acme.example" {
		t.Errorf("started = %v, want name/target set", started)
	}
	id, _ := started["id"].(float64)
	if id <= 0 {
		t.Fatalf("start_engagement returned no positive id: %v", started)
	}

	// get
	res, _, err = srv.CallTool(ctx, mcp.ToolGetEngagement, map[string]interface{}{"id": id})
	if err != nil {
		t.Fatalf("get_engagement: %v", err)
	}
	if res.IsError {
		t.Fatalf("get_engagement IsError: %s", res.Content[0].Text)
	}
	var got map[string]interface{}
	mustJSONInto(t, res.Content[0].Text, &got)
	if got["target"] != "acme.example" {
		t.Errorf("get_engagement = %v, want the started engagement", got)
	}

	// finish (empty status defaults to "complete")
	res, _, err = srv.CallTool(ctx, mcp.ToolFinishEngagement, map[string]interface{}{"id": id})
	if err != nil {
		t.Fatalf("finish_engagement: %v", err)
	}
	if res.IsError {
		t.Fatalf("finish_engagement IsError: %s", res.Content[0].Text)
	}
	var finished map[string]interface{}
	mustJSONInto(t, res.Content[0].Text, &finished)
	if finished["status"] != "complete" {
		t.Errorf("finish_engagement status = %v, want complete", finished["status"])
	}
}
