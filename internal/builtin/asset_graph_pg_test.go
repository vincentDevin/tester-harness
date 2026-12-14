package builtin

import (
	"context"
	"strings"
	"testing"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/execgate"
	"tester-harness/internal/mcp"
	"tester-harness/internal/testkit/pgtest"
)

// get_asset_graph says what it needs when it cannot answer.
func TestGetAssetGraphRefusals(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	call := func(srv *mcp.Server, args map[string]interface{}) string {
		t.Helper()
		res, _, err := srv.CallTool(ctx, mcp.ToolGetAssetGraph, args)
		if err != nil {
			t.Fatal(err)
		}
		if !res.IsError {
			t.Fatalf("get_asset_graph %v answered %q", args, res.Content[0].Text)
		}
		return res.Content[0].Text
	}

	bare := mcp.NewServer(zap.NewNop())
	registerEngagementTools(bare, nil, nil, nil, nil, nil, false, false, execgate.OperatorApproval{}, nil, zap.NewNop())
	if text := call(bare, map[string]interface{}{"engagement_id": 1}); !strings.Contains(text, "Postgres") {
		t.Errorf("without Postgres = %q", text)
	}

	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	srv := mcp.NewServer(zap.NewNop())
	registerEngagementTools(srv, nil, pool, nil, nil, nil, false, false, execgate.OperatorApproval{}, nil, zap.NewNop())
	if text := call(srv, map[string]interface{}{}); !strings.Contains(text, "needs an engagement") {
		t.Errorf("with no engagement = %q", text)
	}
	if text := call(srv, map[string]interface{}{"engagement_id": 1 << 40}); !strings.Contains(text, "not found") {
		t.Errorf("an unknown engagement = %q", text)
	}
}
