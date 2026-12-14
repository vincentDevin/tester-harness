package builtin

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/mcp"
	"tester-harness/internal/testkit/pgtest"

	"go.uber.org/zap"
)

// TestObjectiveToolsRoundTrip exercises the add/get/list/update objective tools
// end to end against a real Postgres through the MCP server. Skips under -short /
// when HARNESS_TEST_PG_DSN is unset (via pgtest.Acquire).
func TestObjectiveToolsRoundTrip(t *testing.T) {
	t.Parallel()
	dsn := pgtest.Acquire(t)
	ctx := context.Background()
	pool, err := pgdb.New(ctx, dsn, zap.NewNop())
	if err != nil {
		t.Fatalf("postgres.New: %v", err)
	}
	t.Cleanup(pool.Close)

	srv := mcp.NewServer(zap.NewNop())
	registerObjectiveTools(srv, pool, nil, zap.NewNop())

	// add
	res, _, err := srv.CallTool(ctx, mcp.ToolAddObjective,
		map[string]interface{}{"title": "map open ports", "phase": "recon"})
	if err != nil {
		t.Fatalf("add_objective: %v", err)
	}
	if res.IsError {
		t.Fatalf("add_objective IsError: %s", res.Content[0].Text)
	}
	var added map[string]interface{}
	mustJSONInto(t, res.Content[0].Text, &added)
	if added["title"] != "map open ports" || added["phase"] != "recon" || added["status"] != "pending" {
		t.Errorf("added objective = %v, want title/phase set and status=pending", added)
	}
	id, _ := added["id"].(float64)
	if id <= 0 {
		t.Fatalf("add_objective returned no positive id: %v", added)
	}

	// get
	res, _, err = srv.CallTool(ctx, mcp.ToolGetObjective, map[string]interface{}{"id": id})
	if err != nil {
		t.Fatalf("get_objective: %v", err)
	}
	if res.IsError {
		t.Fatalf("get_objective IsError: %s", res.Content[0].Text)
	}
	var got map[string]interface{}
	mustJSONInto(t, res.Content[0].Text, &got)
	if got["title"] != "map open ports" {
		t.Errorf("get_objective = %v, want the added objective", got)
	}

	// list — JSON with a count and an objectives array containing our title
	res, _, err = srv.CallTool(ctx, mcp.ToolListObjectives, nil)
	if err != nil {
		t.Fatalf("list_objectives: %v", err)
	}
	if res.IsError {
		t.Fatalf("list_objectives IsError: %s", res.Content[0].Text)
	}
	if !strings.Contains(res.Content[0].Text, "map open ports") {
		t.Errorf("list_objectives missing the added objective: %s", res.Content[0].Text)
	}

	// update status
	res, _, err = srv.CallTool(ctx, mcp.ToolUpdateObjective,
		map[string]interface{}{"id": id, "status": "complete"})
	if err != nil {
		t.Fatalf("update_objective: %v", err)
	}
	if res.IsError {
		t.Fatalf("update_objective IsError: %s", res.Content[0].Text)
	}
	var updated map[string]interface{}
	mustJSONInto(t, res.Content[0].Text, &updated)
	if updated["status"] != "complete" {
		t.Errorf("update_objective status = %v, want complete", updated["status"])
	}
}

func mustJSONInto(t *testing.T, s string, v interface{}) {
	t.Helper()
	if err := json.Unmarshal([]byte(s), v); err != nil {
		t.Fatalf("response is not JSON: %v\n%s", err, s)
	}
}
