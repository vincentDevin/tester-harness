package control

import (
	"context"
	"errors"
	"testing"

	"go.uber.org/zap"

	"tester-harness/internal/artifactledger"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/testkit/pgtest"
)

func TestAbortRunsArtifactCloseout(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "closeout", Target: "app.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	c := New(engs, &fakeSessions{}, nil, nil, nil, nil)
	var closed []int64
	c.SetCloseout(func(_ context.Context, id int64) (artifactledger.Report, error) {
		closed = append(closed, id)
		return artifactledger.Report{EngagementID: id, Total: 1, Outstanding: 1}, nil
	})
	if _, err := c.Abort(ctx, eng.ID, "stop", "alice"); err != nil {
		t.Fatal(err)
	}
	if len(closed) != 1 || closed[0] != eng.ID {
		t.Errorf("closeout calls = %v, want [%d]", closed, eng.ID)
	}
	// A closeout failure does not roll back or block the abort.
	eng2, err := engs.Start(ctx, pgdb.Engagement{Name: "closeout-fail", Target: "app.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	c.SetCloseout(func(context.Context, int64) (artifactledger.Report, error) {
		return artifactledger.Report{}, errors.New("runner down")
	})
	got, err := c.Abort(ctx, eng2.ID, "stop", "alice")
	if err != nil || got.Status != pgdb.EngagementAborted {
		t.Errorf("abort with closeout error = %+v, %v", got, err)
	}
}
