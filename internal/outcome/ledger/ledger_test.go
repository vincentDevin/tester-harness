package ledger

import (
	"context"
	"testing"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/testkit/pgtest"

	"go.uber.org/zap"
)

func TestNewWithoutPostgres(t *testing.T) {
	t.Parallel()
	if New(nil, nil) != nil {
		t.Error("New(nil, nil) must be nil")
	}
}

// TestCoverageForDerivesTheGridRollUp pins the wiring: the store records what
// the ATT&CK grid derives, and an engagement with nothing charted is a
// zero roll-up, not an error.
func TestCoverageForDerivesTheGridRollUp(t *testing.T) {
	t.Parallel()
	dsn := pgtest.Acquire(t)
	ctx := context.Background()
	pool, err := pgdb.New(ctx, dsn, zap.NewNop())
	if err != nil {
		t.Fatalf("postgres.New: %v", err)
	}
	t.Cleanup(pool.Close)

	engagements := pgdb.NewEngagements(pool)
	engagements.SetTargets(pgdb.NewTargets(pool))
	eng, err := engagements.Start(ctx, pgdb.Engagement{Name: "ledger-coverage", Target: "coverage.example.com"})
	if err != nil {
		t.Fatalf("Start = %v", err)
	}
	if _, err := pgdb.NewCampaignTechniques(pool).Add(ctx, eng.ID, []string{"T1595"}, "recon", "test"); err != nil {
		t.Fatalf("Add campaign: %v", err)
	}

	store := New(pool, engagements)
	coverage := store.CoverageFor(ctx, eng.ID)
	if coverage == nil {
		t.Fatal("CoverageFor = nil, want the grid's roll-up")
	}
	if coverage.Techniques != 1 || coverage.Planned != 1 || coverage.NotAttempted != 1 {
		t.Errorf("coverage = %+v, want one planned, unexercised technique", coverage)
	}

	empty := store.CoverageFor(ctx, 987654)
	if empty == nil || empty.Techniques != 0 {
		t.Errorf("coverage of an unknown engagement = %+v, want a zero roll-up", empty)
	}
	if New(pool, nil).CoverageFor(ctx, eng.ID) == nil {
		t.Error("without a findings store the grid must still answer")
	}
}
