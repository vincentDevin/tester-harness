package report

import (
	"context"
	"strings"
	"testing"

	pgdb "tester-harness/internal/database/postgres"
)

// A report counts each attempt that did not succeed by its cause: stopped by
// a control, lost to noise, or a target that was not vulnerable. A failure
// recorded before causes existed is counted apart, never guessed.
func TestReportCountsAttemptsByCause(t *testing.T) {
	pool := newReportTestPool(t)
	ctx := context.Background()
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "report-attempts", Target: "app.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	var authID int64
	if err := pool.QueryRow(ctx, `INSERT INTO harness.authorizations (title, client_name, document, document_sha256, size_bytes, attested_by, attested_at)
		VALUES ('letter', 'Example Corp', '\x00'::bytea, $1, 1, 'operator', now()) RETURNING id`, strings.Repeat("e", 64)).Scan(&authID); err != nil {
		t.Fatal(err)
	}
	attempts := pgdb.NewExploitAttempts(pool)
	record := func(mode, outcome, cause, basis string) {
		t.Helper()
		in := pgdb.RecordAttemptInput{EngagementID: eng.ID, TargetAsset: "app.example.com", Technique: "exploit/x",
			Mode: mode, Outcome: outcome, FailureCause: cause, FailureBasis: basis}
		if mode == pgdb.AttemptModeExecuted && outcome != pgdb.OutcomeRefused {
			in.AuthorizationID = &authID
		}
		if outcome == pgdb.OutcomeSucceeded {
			in.PredicateKind = "output_contains"
		}
		if _, err := attempts.Record(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	record(pgdb.AttemptModeExecuted, pgdb.OutcomeRefused, "policy", "gate:out_of_scope")
	record(pgdb.AttemptModeExecuted, pgdb.OutcomeRefused, "approval", "gate:approval_denied")
	record(pgdb.AttemptModeExecuted, pgdb.OutcomeInconclusive, "defended", "signature:waf")
	record(pgdb.AttemptModeExecuted, pgdb.OutcomeFailed, "tool_error", "exec:timeout")
	record(pgdb.AttemptModeExecuted, pgdb.OutcomeInconclusive, "not_vulnerable", "signature:msf-not-vulnerable")
	record(pgdb.AttemptModeExecuted, pgdb.OutcomeSucceeded, "", "")
	record(pgdb.AttemptModeDryRun, pgdb.OutcomePlanned, "", "")
	// A failure recorded before causes existed: this test's own database
	// lifts the check that new rows now meet.
	if _, err := pool.Exec(ctx, `ALTER TABLE harness.exploit_attempts DROP CONSTRAINT exploit_attempts_failure_cause_set_check`); err != nil {
		t.Fatal(err)
	}
	record(pgdb.AttemptModeExecuted, pgdb.OutcomeFailed, "", "")

	b := NewBuilder(engs, pgdb.NewToolRuns(pool), pgdb.NewAuthorizations(pool))
	b.SetAttempts(attempts)
	rep, err := b.Build(ctx, eng.ID, BuildOptions{})
	if err != nil {
		t.Fatal(err)
	}
	a := rep.Attempts
	if a == nil || len(a.Items) != 8 || a.BlockedByControls != 3 || a.ExecutionNoise != 1 || a.NotVulnerable != 1 ||
		a.Succeeded != 1 || a.Planned != 1 || a.Unattributed != 1 {
		t.Fatalf("attempts = %+v", a)
	}
	if a.Items[0].Basis != "gate:out_of_scope" || a.Items[0].ID > a.Items[7].ID {
		t.Errorf("attempts are listed oldest first: %+v", a.Items)
	}
	for _, x := range a.Items {
		// output_contains is moderate proof; only what succeeded is graded.
		if want := map[bool]string{true: "moderate"}[x.Outcome == pgdb.OutcomeSucceeded]; x.Proof != want {
			t.Errorf("attempt #%d (%s) proof = %q, want %q", x.ID, x.Outcome, x.Proof, want)
		}
	}

	pool.Close()
	if _, err := b.buildAttempts(ctx, eng.ID); err == nil {
		t.Error("a store that cannot be read was ignored")
	}
}
