package postgres

import (
	"context"
	"fmt"
	"testing"

	"tester-harness/internal/findings"
)

// Every statement of the finding stores fails in turn: each failure comes back
// as an error, and a move made in one transaction leaves nothing behind.
func TestFndFindingStoresFailEachStatement(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	engs, pool, engID, id := triageFinding(t)
	tickets := NewFindingTickets(pool)
	f := withFaults(pool)
	failed := func(t *testing.T, got map[string]int, kinds ...string) {
		t.Helper()
		for _, k := range kinds {
			if got[k] == 0 {
				t.Errorf("failed %v, want a %s among them", got, k)
			}
		}
	}

	t.Run("triage", func(t *testing.T) {
		got := failEachStatement(t, pool, f, true, func(int) error {
			_, err := engs.Triage(ctx, id, TriageInput{To: findings.Confirmed, ActorKind: findings.ActorOperator, Actor: "alice", EngagementID: engID})
			return err
		})
		failed(t, got, stmtBegin, stmtRow, stmtExec, stmtCommit)
	})
	t.Run("proof held", func(t *testing.T) {
		got := failEachStatement(t, pool, f, true, func(int) error {
			_, err := engs.RecordProofHeld(ctx, id, engID, "exploit:1", "held")
			return err
		})
		failed(t, got, stmtBegin, stmtRow, stmtCommit)
	})
	t.Run("change finding", func(t *testing.T) {
		got := failEachStatement(t, pool, f, true, func(int) error {
			evs, err := engs.ChangeFinding(ctx, id, FindingChange{Status: findings.Remediated, Owner: strp("Web team"), DueDate: strp("2030-01-31"), By: "alice"})
			if err == nil && len(evs) != 3 {
				return fmt.Errorf("events = %+v, want a move, an owner and a due date", evs)
			}
			return err
		})
		failed(t, got, stmtBegin, stmtRow, stmtExec, stmtCommit)
	})
	t.Run("file ticket", func(t *testing.T) {
		got := failEachStatement(t, pool, f, true, func(run int) error {
			_, created, err := tickets.File(ctx, id, fmt.Sprintf("tracker%d", run), "alice", func(context.Context) (string, string, error) {
				return "42", "https://tracker.example.com/42", nil
			})
			if err == nil && !created {
				return fmt.Errorf("run %d filed nothing", run)
			}
			return err
		})
		failed(t, got, stmtBegin, stmtExec, stmtRow, stmtCommit)
	})
}

// The finding queries, the scope coverage summary and the retest comparison
// each fail on every statement they send, and on reading their rows.
func TestFndFindingReadsFailEachStatement(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, engs, base := covbEngagement(t, "fndreads")
	curr, err := engs.Start(ctx, Engagement{Name: "fndreads-2", Target: "fndreads2.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	record := func(eng Engagement, fp string) {
		t.Helper()
		if _, _, err := engs.RecordFinding(ctx, RecordFindingInput{EngagementID: eng.ID, TargetID: eng.TargetID,
			Title: "title " + fp, Severity: "high", Fingerprint: fp, ATTCKTechniqueID: "T1190"}); err != nil {
			t.Fatal(err)
		}
	}
	record(base, "fp-a")
	record(base, "fp-b")
	record(curr, "fp-a")
	record(curr, "fp-c")
	if err := engs.RecordScopeCoverage(ctx, ScopeCoverage{EngagementID: base.ID, TestID: "web-1", State: "run"}); err != nil {
		t.Fatal(err)
	}
	f := withFaults(pool)

	t.Run("search", func(t *testing.T) {
		got := failEachStatement(t, pool, f, true, func(int) error {
			out, total, err := engs.SearchFindings(ctx, FindingFilter{EngagementID: &base.ID, Fingerprint: "fp-a", Limit: 5})
			if err == nil && (total != 1 || len(out) != 1) {
				return fmt.Errorf("search = %d/%d, want 1", len(out), total)
			}
			return err
		})
		if got[stmtRow] == 0 || got[stmtQuery] == 0 || got[stmtQuery+" read"] == 0 {
			t.Errorf("failed %v", got)
		}
	})
	t.Run("stats", func(t *testing.T) {
		got := failEachStatement(t, pool, f, true, func(int) error {
			_, err := engs.FindingStatsFor(ctx, FindingFilter{})
			return err
		})
		if got[stmtQuery] == 0 || got[stmtQuery+" read"] == 0 {
			t.Errorf("failed %v", got)
		}
	})
	t.Run("scope coverage summary", func(t *testing.T) {
		got := failEachStatement(t, pool, f, true, func(int) error {
			_, err := engs.ScopeCoverageSummary(ctx, base.ID)
			return err
		})
		if got[stmtQuery] == 0 || got[stmtQuery+" read"] == 0 {
			t.Errorf("failed %v", got)
		}
	})
	t.Run("retest diff", func(t *testing.T) {
		got := failEachStatement(t, pool, f, true, func(int) error {
			diff, err := engs.RetestDiff(ctx, base.ID, curr.ID)
			if err == nil && (len(diff) != 3 || diff[0].ATTCKTechniqueName == "") {
				return fmt.Errorf("diff = %+v, want three findings with a technique name", diff)
			}
			return err
		})
		if got[stmtQuery] == 0 || got[stmtQuery+" read"] == 0 {
			t.Errorf("failed %v", got)
		}
	})
}
