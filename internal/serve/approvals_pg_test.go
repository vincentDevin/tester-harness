package serve

import (
	"context"
	"testing"
	"time"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/testkit/pgtest"
)

func TestApprovalsAreSealedInTheActivityLog(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "sealed", Target: "app.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	acts := pgdb.NewActivityEvents(pool)
	store := pgdb.NewApprovals(pool)
	store.SetAudit(approvalAudit, nil)

	approved, err := store.Create(ctx, pgdb.CreateApprovalInput{EngagementID: eng.ID, ToolName: "sqlmap", Reason: "ask", Rule: "intercept_ask", ExpiresAt: time.Now().Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Decide(ctx, approved.ID, true, "alice", "in scope"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Create(ctx, pgdb.CreateApprovalInput{EngagementID: eng.ID, ToolName: "hydra", Reason: "ask", ExpiresAt: time.Now().Add(-time.Second)}); err != nil {
		t.Fatal(err)
	}
	if n, err := store.ExpireOverdue(ctx); err != nil || n != 1 {
		t.Fatalf("ExpireOverdue = %d, %v", n, err)
	}
	if _, err := acts.SealChain(ctx, 0); err != nil {
		t.Fatal(err)
	}
	v, err := acts.VerifyChain(ctx)
	if err != nil || !v.Intact || v.Checked != 4 {
		t.Fatalf("chain = %+v, %v; want 4 sealed rows intact", v, err)
	}

	var decidedBy, expired string
	if err := pool.QueryRow(ctx, `SELECT payload->>'decided_by' FROM harness.activity_events
		WHERE event_type = $1 AND status = 'approved'`, events.TypeApprovalDecided).Scan(&decidedBy); err != nil || decidedBy != "alice" {
		t.Errorf("approved decision row: decided_by %q, %v", decidedBy, err)
	}
	if err := pool.QueryRow(ctx, `SELECT source FROM harness.activity_events
		WHERE event_type = $1 AND status = 'expired'`, events.TypeApprovalDecided).Scan(&expired); err != nil || expired != events.SourceSystem {
		t.Errorf("expiry row: source %q, %v", expired, err)
	}
}
