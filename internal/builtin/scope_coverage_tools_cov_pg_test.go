package builtin

import (
	"context"
	"strings"
	"testing"

	"go.uber.org/zap"

	"tester-harness/internal/mcp"
)

func TestRecordScopeCoverage(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	noStore := mcp.NewServer(zap.NewNop())
	registerScopeCoverageTool(noStore, nil, zap.NewNop())
	if text, isErr := covACall(t, noStore, ctx, mcp.ToolRecordScopeCoverage, map[string]any{"test_id": "a", "state": "run"}); !isErr || !strings.Contains(text, "Postgres") {
		t.Errorf("without a store = %v %q", isErr, text)
	}

	pool := covAPool(t)
	srv := mcp.NewServer(zap.NewNop())
	registerScopeCoverageTool(srv, covAEngagements(pool), zap.NewNop())

	if text, isErr := covACall(t, srv, ctx, mcp.ToolRecordScopeCoverage, map[string]any{"test_id": "a", "state": "run"}); !isErr || !strings.Contains(text, "No active engagement") {
		t.Errorf("unbound = %v %q", isErr, text)
	}

	bound, eng := covABound(t, pool, "cov", "cov.example.com", `{}`)
	for _, tc := range []struct {
		args map[string]any
		want string
	}{
		{map[string]any{"state": "run"}, "test_id is required"},
		{map[string]any{"test_id": "WSTG-ATHN-01", "state": "maybe"}, "invalid coverage state"},
		{map[string]any{"test_id": "WSTG-ATHN-01", "state": "not_run"}, "requires a reason"},
	} {
		if text, isErr := covACall(t, srv, bound, mcp.ToolRecordScopeCoverage, tc.args); !isErr || !strings.Contains(text, "Failed to record scope coverage") || !strings.Contains(text, tc.want) {
			t.Errorf("record %v = %v %q, want %q", tc.args, isErr, text, tc.want)
		}
	}

	text, isErr := covACall(t, srv, bound, mcp.ToolRecordScopeCoverage, map[string]any{"test_id": " WSTG-ATHN-01 ", "state": "not_run", "reason": "lockout risk"})
	if isErr || !strings.Contains(text, "Coverage so far: 0 run, 1 in-scope but not executed, 0 out of scope.") {
		t.Fatalf("not_run = %v %q", isErr, text)
	}
	// Recording the same test again overwrites the earlier entry.
	text, isErr = covACall(t, srv, bound, mcp.ToolRecordScopeCoverage, map[string]any{"test_id": "WSTG-ATHN-01", "state": "run"})
	if isErr || !strings.Contains(text, "1 run, 0 in-scope but not executed") || !strings.Contains(text, "engagement #") {
		t.Errorf("overwrite = %v %q (engagement %d)", isErr, text, eng.ID)
	}
}
