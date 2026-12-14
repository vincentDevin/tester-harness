package report

import (
	"context"
	"testing"

	pgdb "tester-harness/internal/database/postgres"
)

// TestReportReadsOutcomeLedger pins the read-through: a report built with an
// outcomes store carries the stored ledger, and its attempt roll-up is sourced
// from the ledger's counts rather than re-aggregated, so the two agree.
func TestReportReadsOutcomeLedger(t *testing.T) {
	t.Parallel()
	pool := newReportTestPool(t)
	ctx := context.Background()
	engStore := pgdb.NewEngagements(pool)
	engStore.SetTargets(pgdb.NewTargets(pool))
	runsStore := pgdb.NewToolRuns(pool)
	outcomes := pgdb.NewEngagementOutcomes(pool)
	attempts := pgdb.NewExploitAttempts(pool)

	eng, err := engStore.Start(ctx, pgdb.Engagement{Name: "readthrough", Target: "rt.example.com"})
	if err != nil {
		t.Fatalf("Start = %v", err)
	}
	if _, _, err := engStore.RecordFinding(ctx, pgdb.RecordFindingInput{
		EngagementID: eng.ID, TargetID: eng.TargetID, Title: "x", Severity: "high", Fingerprint: "fp-rt",
	}); err != nil {
		t.Fatalf("RecordFinding = %v", err)
	}
	auth, _, err := pgdb.NewAuthorizations(pool).Create(ctx, pgdb.CreateAuthorizationInput{
		Title: "sow", ClientName: "c", Document: []byte("x"), AttestedBy: "op",
	})
	if err != nil {
		t.Fatalf("Create authorization = %v", err)
	}
	if _, err := attempts.Record(ctx, pgdb.RecordAttemptInput{
		EngagementID: eng.ID, TargetAsset: "rt.example.com", Technique: "T1190",
		Mode: pgdb.AttemptModeExecuted, Outcome: pgdb.OutcomeSucceeded, AuthorizationID: &auth.ID,
		PredicateKind: "output_matches",
	}); err != nil {
		t.Fatalf("Record attempt = %v", err)
	}
	if _, _, err := engStore.FinishWithOutcome(ctx, eng.ID, "complete", nil, outcomes); err != nil {
		t.Fatalf("FinishWithOutcome = %v", err)
	}

	b := NewBuilder(engStore, runsStore, pgdb.NewAuthorizations(pool))
	b.SetAttempts(attempts)
	b.SetOutcomes(outcomes)
	rep, err := b.Build(ctx, eng.ID, BuildOptions{})
	if err != nil {
		t.Fatalf("Build = %v", err)
	}

	if rep.Outcome == nil {
		t.Fatal("report carries no outcome ledger")
	}
	if rep.Outcome.EngagementID != eng.ID || rep.Outcome.Target != "rt.example.com" {
		t.Errorf("outcome subject = %+v", rep.Outcome)
	}
	if rep.Outcome.FindingsByDisposition["open"] != 1 {
		t.Errorf("outcome dispositions = %v, want the open finding", rep.Outcome.FindingsByDisposition)
	}
	if rep.Outcome.Attempts.ByOutcome[pgdb.OutcomeSucceeded] != 1 {
		t.Errorf("outcome attempts = %v, want one succeeded", rep.Outcome.Attempts.ByOutcome)
	}
	// The report's roll-up reads the ledger, not a re-aggregation.
	if rep.Attempts == nil || rep.Attempts.Succeeded != 1 || rep.Attempts.Planned != 0 {
		t.Errorf("attempt roll-up = %+v, want succeeded from the ledger", rep.Attempts)
	}
}

// TestReportWithoutOutcomeLedgerFallsBack pins the degrade rule: without an
// outcomes store (or a ledger row) the report carries no outcome and falls
// back to its own aggregation, exactly as before the ledger landed.
func TestReportWithoutOutcomeLedgerFallsBack(t *testing.T) {
	t.Parallel()
	pool := newReportTestPool(t)
	ctx := context.Background()
	engStore := pgdb.NewEngagements(pool)
	engStore.SetTargets(pgdb.NewTargets(pool))
	runsStore := pgdb.NewToolRuns(pool)

	eng, err := engStore.Start(ctx, pgdb.Engagement{Name: "no-ledger", Target: "nl.example.com"})
	if err != nil {
		t.Fatalf("Start = %v", err)
	}

	rep, err := NewBuilder(engStore, runsStore, pgdb.NewAuthorizations(pool)).Build(ctx, eng.ID, BuildOptions{})
	if err != nil {
		t.Fatalf("Build = %v", err)
	}
	if rep.Outcome != nil {
		t.Errorf("report carries an outcome without an outcomes store: %+v", rep.Outcome)
	}
}
