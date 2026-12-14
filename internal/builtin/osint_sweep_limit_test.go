package builtin

import (
	"context"
	"strings"
	"testing"

	"go.uber.org/zap"

	"tester-harness/internal/mcp"
	"tester-harness/internal/osint"
)

func TestOSINTSweepRejectsBadResolveLimit(t *testing.T) {
	srv := mcp.NewServer(zap.NewNop())
	registerOSINTSweep(osintSweepDeps{server: srv, sweeper: osint.NewSweeper(nil, nil, nil, nil, nil, nil, nil), logger: zap.NewNop()})
	for _, v := range []any{-1, 0, "lots"} {
		res, _, err := srv.CallTool(context.Background(), mcp.ToolOSINTSweep, map[string]any{
			"engagement_id": 1, "mode": osint.ModePassiveLight, "resolve_limit": v,
		})
		if err != nil {
			t.Fatal(err)
		}
		if !res.IsError || !strings.Contains(res.Content[0].Text, "resolve_limit") {
			t.Errorf("resolve_limit=%v: %+v", v, res.Content)
		}
	}
}
