package postgres

import (
	"context"
	"testing"
)

// TestBenchmarkRunCreateFaults fails every statement of Create in turn: each
// failure surfaces and leaves no run or metric behind.
func TestBenchmarkRunCreateFaults(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	ctx := context.Background()
	store := NewBenchmarkRuns(pool)
	card := benchTestCard("faults.example.com")
	faults := withFaults(pool)

	failed := failEachStatement(t, pool, faults, true, func(int) error {
		_, err := store.Create(ctx, card, BenchmarkRunWindow{})
		return err
	})
	if failed[stmtBegin] != 1 || failed[stmtRow] != 1 || failed[stmtExec] != len(card.Metrics) || failed[stmtCommit] != 1 {
		t.Errorf("failed statements = %v, want begin, the header row, every metric and commit", failed)
	}

	// Only the successful sweep run is stored, whole.
	var runs, results int
	if err := pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM harness.benchmark_runs),
		(SELECT count(*) FROM harness.benchmark_results)`).Scan(&runs, &results); err != nil {
		t.Fatalf("count rows: %v", err)
	}
	if runs != 1 || results != len(card.Metrics) {
		t.Errorf("after the sweep = %d runs / %d results, want 1 / %d", runs, results, len(card.Metrics))
	}
}

// TestBenchmarkRunReadFaults fails every statement of Get and List in turn.
func TestBenchmarkRunReadFaults(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	ctx := context.Background()
	store := NewBenchmarkRuns(pool)
	card := benchTestCard("read-faults.example.com")
	first, err := store.Create(ctx, card, BenchmarkRunWindow{})
	if err != nil {
		t.Fatalf("Create = %v", err)
	}
	if _, err := store.Create(ctx, card, BenchmarkRunWindow{}); err != nil {
		t.Fatalf("Create second = %v", err)
	}
	faults := withFaults(pool)

	t.Run("get", func(t *testing.T) {
		got := failEachStatement(t, pool, faults, false, func(int) error {
			_, err := store.Get(ctx, first)
			return err
		})
		if got[stmtRow] != 1 || got[stmtQuery] != 1 || got[stmtQuery+" read"] != 1 {
			t.Errorf("failed statements = %v, want the header row and the metric query (send and read)", got)
		}
	})
	t.Run("list", func(t *testing.T) {
		got := failEachStatement(t, pool, faults, false, func(int) error {
			_, err := store.List(ctx, BenchmarkFilter{Target: "read-faults.example.com"})
			return err
		})
		if got[stmtQuery] != 2 || got[stmtQuery+" read"] != 2 {
			t.Errorf("failed statements = %v, want the header and metric queries (send and read)", got)
		}
	})
}

// TestBenchmarkFactsFaults fails every statement of Facts in turn.
func TestBenchmarkFactsFaults(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	ctx := context.Background()
	engagements := NewEngagements(pool)
	engagements.SetTargets(NewTargets(pool))
	eng, err := engagements.Start(ctx, Engagement{Name: "bench-facts-faults", Target: "facts-faults.example.com"})
	if err != nil {
		t.Fatalf("Start = %v", err)
	}
	findingID, _, err := engagements.RecordFinding(ctx, RecordFindingInput{
		EngagementID: eng.ID, TargetID: eng.TargetID, Title: "x", Severity: "high", Fingerprint: "fp-facts-faults",
	})
	if err != nil {
		t.Fatalf("RecordFinding = %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO harness.technique_observations
		(engagement_id, kind, ref_id, attck_technique_id, started_at)
		VALUES ($1, 'tool_run', 1, 'T1046', now())`, eng.ID); err != nil {
		t.Fatalf("insert observation: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO harness.tool_runs
		(engagement_id, tool_name, args, duration_ms) VALUES ($1, 'nmap', '{}'::jsonb, 100)`, eng.ID); err != nil {
		t.Fatalf("insert tool run: %v", err)
	}
	retestEng, err := engagements.Start(ctx, Engagement{Name: "bench-facts-faults-retest", Target: "facts-faults.example.com"})
	if err != nil {
		t.Fatalf("Start retest = %v", err)
	}
	var runID int64
	if err := pool.QueryRow(ctx, `INSERT INTO harness.retest_runs
		(baseline_engagement_id, retest_engagement_id, status, finished_at)
		VALUES ($1, $2, 'finished', now()) RETURNING id`, eng.ID, retestEng.ID).Scan(&runID); err != nil {
		t.Fatalf("insert retest run: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO harness.retest_results
		(retest_run_id, finding_id, outcome, answered) VALUES ($1, $2, 'fixed', true)`, runID, findingID); err != nil {
		t.Fatalf("insert retest result: %v", err)
	}

	facts := NewBenchmarkFacts(pool)
	faults := withFaults(pool)
	got := failEachStatement(t, pool, faults, false, func(int) error {
		_, err := facts.Facts(ctx, eng.ID)
		return err
	})
	if got[stmtRow] != 4 || got[stmtQuery] != 3 || got[stmtQuery+" read"] != 3 {
		t.Errorf("failed statements = %v, want four rows and all three queries (send and read)", got)
	}
}
