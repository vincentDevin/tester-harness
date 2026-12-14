package osint

import (
	"context"
	"strings"
	"sync"
	"testing"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/testkit/pgtest"
	"tester-harness/internal/toolapi"
)

// TestSweepStepsRunUnderEngagementBinding: every passive step sees the swept
// engagement's id and scope on its context, even when the caller's context is
// bound to a different engagement; a malformed stored scope fails the sweep.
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
		Name: "osint-bind", Target: "example.com",
		Scope: []byte(`{"hostnames":["example.com",".example.com"]}`),
	})
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var seen []string
	srv := mcp.NewServer(zap.NewNop())
	probe := func(ctx context.Context, _ map[string]any) (*toolapi.ToolResult, error) {
		sc, engID := sandbox.ScopeFromContext(ctx)
		mu.Lock()
		seen = append(seen, strings.Join(sc.Hostnames, ","))
		if engID != eng.ID {
			seen[len(seen)-1] = "WRONG-ENGAGEMENT"
		}
		mu.Unlock()
		return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: ""}}}, nil
	}
	for _, name := range []string{"subfinder", "crt_sh", "waybackurls", "gau"} {
		srv.RegisterTool(toolapi.Tool{Name: name}, probe)
	}

	other, err := sandbox.BindEngagement(ctx, eng.ID+1000, "", "other.test", []byte(`{"hostnames":["other.test"]}`), sandbox.EngagementState{})
	if err != nil {
		t.Fatal(err)
	}
	res, err := NewSweeper(srv, nil, nil, nil, engagements, nil, nil).SweepWithOptions(other, eng.ID, ModePassiveOnly, SweepOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if res.StepsRun != 4 || len(seen) != 4 {
		t.Fatalf("steps run %d, probe calls %d; want 4", res.StepsRun, len(seen))
	}
	for i, s := range seen {
		if s != "example.com,.example.com" {
			t.Errorf("step %d saw %q", i, s)
		}
	}

	if _, err := pool.Exec(ctx, `UPDATE harness.engagements SET scope = '"not-an-object"'::jsonb WHERE id = $1`, eng.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := NewSweeper(srv, nil, nil, nil, engagements, nil, nil).SweepWithOptions(ctx, eng.ID, ModePassiveOnly, SweepOptions{}); err == nil {
		t.Fatal("a malformed stored scope must fail the sweep")
	}
}
