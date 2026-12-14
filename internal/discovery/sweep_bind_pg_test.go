package discovery

import (
	"context"
	"sync"
	"testing"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/testkit/pgtest"
	"tester-harness/internal/toolapi"
)

// TestSweepStepsRunUnderEngagementBinding: every sweep step sees the swept
// engagement's id and full scope on its context (what the executor's scope
// gate and the governor read), even when the caller's context is bound to a
// different engagement.
func TestSweepStepsRunUnderEngagementBinding(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	engagements := pgdb.NewEngagements(pool)
	engagements.SetTargets(pgdb.NewTargets(pool))
	eng, err := engagements.Start(ctx, pgdb.Engagement{
		Name: "sweep-bind", Target: "198.51.100.1",
		Scope: []byte(`{"cidrs":["198.51.100.0/30"],"forbidden_tools":["sqlmap"]}`),
	})
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	type seenCall struct {
		eng       int64
		cidrs     int
		forbidden int
	}
	var seen []seenCall
	srv := mcp.NewServer(zap.NewNop())
	probe := func(ctx context.Context, _ map[string]any) (*toolapi.ToolResult, error) {
		sc, engID := sandbox.ScopeFromContext(ctx)
		mu.Lock()
		seen = append(seen, seenCall{engID, len(sc.CIDRs), len(sc.ForbiddenTools)})
		mu.Unlock()
		return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: ""}}}, nil
	}
	srv.RegisterTool(toolapi.Tool{Name: "nmap-advanced"}, probe)
	srv.RegisterTool(toolapi.Tool{Name: "nmap"}, probe)

	other, err := sandbox.BindEngagement(ctx, eng.ID+1000, "", "203.0.113.9", []byte(`{"cidrs":["203.0.113.0/24"]}`), sandbox.EngagementState{})
	if err != nil {
		t.Fatal(err)
	}
	res, err := New(srv, nil, engagements, nil, nil).Sweep(other, eng.ID, "quick")
	if err != nil {
		t.Fatal(err)
	}
	if res.StepsRun == 0 || len(seen) != res.StepsRun {
		t.Fatalf("steps run %d, probe calls %d", res.StepsRun, len(seen))
	}
	for i, c := range seen {
		if c.eng != eng.ID || c.cidrs != 1 || c.forbidden != 1 {
			t.Errorf("step %d saw engagement %d, %d cidrs, %d forbidden tools; want %d, 1, 1", i, c.eng, c.cidrs, c.forbidden, eng.ID)
		}
	}
}
