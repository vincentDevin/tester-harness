package builtin

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"go.uber.org/zap"

	"tester-harness/internal/assets"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/execgate"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/testkit/pgtest"
)

// TestAgentSeesButCannotSetAssetClasses: get_engagement shows the classes in
// force, and propose_roe can only draft them, inside the scope.
func TestAgentSeesButCannotSetAssetClasses(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	srv := mcp.NewServer(zap.NewNop())
	registerEngagementTools(srv, nil, pool, &captureBus{}, nil, nil, false, true, execgate.OperatorApproval{}, nil, zap.NewNop())
	registerRoETools(srv, pgdb.NewRoEs(pool), nil, zap.NewNop())
	call := func(ctx context.Context, tool string, args map[string]any) (map[string]any, string, bool) {
		t.Helper()
		res, _, err := srv.CallTool(ctx, tool, args)
		if err != nil {
			t.Fatalf("%s: %v", tool, err)
		}
		var out map[string]any
		_ = json.Unmarshal([]byte(res.Content[0].Text), &out)
		return out, res.Content[0].Text, res.IsError
	}

	bound := sandbox.WithBinder(ctx, sandbox.NewBinding())
	started, text, isErr := call(bound, mcp.ToolStartEngagement, map[string]any{
		"name": "assets", "target": "app.example.com", "scope": map[string]any{"hostnames": []any{".example.com"}}})
	if isErr {
		t.Fatalf("start = %s", text)
	}
	engID := int64(started["id"].(float64))
	if _, err := pgdb.NewAssetClasses(pool).ReplaceForEngagement(ctx, engID, []assets.Class{
		{Match: sandbox.Targets{Hostnames: []string{"db.example.com"}}, Criticality: assets.CrownJewel, DataClasses: []string{"pci"}}}); err != nil {
		t.Fatal(err)
	}
	got, _, _ := call(ctx, mcp.ToolGetEngagement, map[string]any{"id": engID})
	classes, _ := got["asset_classes"].([]any)
	if len(classes) != 1 || classes[0].(map[string]any)["criticality"] != "crown_jewel" {
		t.Errorf("get_engagement asset_classes = %v", got["asset_classes"])
	}

	draft := func(match string) (string, bool) {
		var doc map[string]any
		_ = json.Unmarshal([]byte(`{"scope":{"hostnames":[".example.com"]},"assets":[{"match":{"hostnames":["`+match+`"]},"criticality":"high"}]}`), &doc)
		_, text, isErr := call(bound, mcp.ToolProposeRoE, map[string]any{"document": doc})
		return text, isErr
	}
	if text, isErr := draft("db.other.test"); !isErr || !strings.Contains(text, "db.other.test is outside the RoE scope") {
		t.Errorf("propose an asset class outside the scope = %s", text)
	}
	if text, isErr := draft("api.example.com"); isErr || !strings.Contains(text, `"ready_to_sign": true`) {
		t.Errorf("propose an asset class inside the scope = %s", text)
	}
	if rows, _ := pgdb.NewAssetClasses(pool).ForEngagement(ctx, engID); len(rows) != 1 {
		t.Errorf("a drafted class took effect before signing: %+v", rows)
	}
}
