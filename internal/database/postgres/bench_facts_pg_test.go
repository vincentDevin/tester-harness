package postgres

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"tester-harness/internal/bench"
	"tester-harness/internal/priority"
)

// TestBenchmarkFacts pins the facts read: findings with their evidence class,
// asset and latest priority; exercised techniques; tool cost; and the latest
// finished retest outcome per finding.
func TestBenchmarkFacts(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	ctx := context.Background()
	engagements := NewEngagements(pool)
	engagements.SetTargets(NewTargets(pool))

	eng, err := engagements.Start(ctx, Engagement{Name: "bench-facts", Target: "facts.example.com"})
	if err != nil {
		t.Fatalf("Start = %v", err)
	}
	record := func(title, severity, fingerprint string, evidence map[string]any, status string) int64 {
		t.Helper()
		id, _, err := engagements.RecordFinding(ctx, RecordFindingInput{
			EngagementID: eng.ID, TargetID: eng.TargetID, Title: title, Severity: severity,
			Fingerprint: fingerprint, Evidence: evidence, Status: status,
		})
		if err != nil {
			t.Fatalf("RecordFinding(%s) = %v", title, err)
		}
		return id
	}
	f1 := record("SQL injection", "High", "fp-bench-sqli",
		map[string]any{"vulnerability_type": "sqli", "target": "app.example.com"}, "confirmed")
	f2 := record("Missing header", "low", "fp-bench-header", nil, "")

	// Two decisions for f1: only the latest counts.
	if _, err := pool.Exec(ctx, `INSERT INTO harness.finding_priority
		(finding_id, outcome, input_tuple, matched_rule, policy_version, computed_at)
		VALUES ($1, 'track', '{}'::jsonb, 'test', 'test', now() - interval '1 hour'),
		       ($1, 'act', '{}'::jsonb, 'test', 'test', now())`, f1); err != nil {
		t.Fatalf("insert priority: %v", err)
	}

	// Distinct techniques, newest repeated, and one with no technique.
	if _, err := pool.Exec(ctx, `INSERT INTO harness.technique_observations
		(engagement_id, kind, ref_id, attck_technique_id, started_at)
		VALUES ($1, 'tool_run', 1, 'T1046', now()),
		       ($1, 'tool_run', 2, 'T1595', now()),
		       ($1, 'tool_run', 3, 'T1595', now()),
		       ($1, 'beacon_test', 1, '', now())`, eng.ID); err != nil {
		t.Fatalf("insert observations: %v", err)
	}

	// A NULL duration counts as zero while still counting as a call.
	if _, err := pool.Exec(ctx, `INSERT INTO harness.tool_runs
		(engagement_id, tool_name, args, duration_ms)
		VALUES ($1, 'nmap', '{}'::jsonb, 1200),
		       ($1, 'nuclei', '{}'::jsonb, 800),
		       ($1, 'curl', '{}'::jsonb, NULL)`, eng.ID); err != nil {
		t.Fatalf("insert tool runs: %v", err)
	}

	startRetest := func(name string) int64 {
		t.Helper()
		r, err := engagements.Start(ctx, Engagement{Name: name, Target: "facts.example.com"})
		if err != nil {
			t.Fatalf("Start %s = %v", name, err)
		}
		return r.ID
	}
	firstEng := startRetest("bench-facts-retest-first")
	secondEng := startRetest("bench-facts-retest-second")
	runningEng := startRetest("bench-facts-retest-running")

	var first, second, running int64
	if err := pool.QueryRow(ctx, `INSERT INTO harness.retest_runs
		(baseline_engagement_id, retest_engagement_id, status, finished_at)
		VALUES ($1, $2, 'finished', now() - interval '1 hour') RETURNING id`, eng.ID, firstEng).Scan(&first); err != nil {
		t.Fatalf("insert first finished run: %v", err)
	}
	if err := pool.QueryRow(ctx, `INSERT INTO harness.retest_runs
		(baseline_engagement_id, retest_engagement_id, status, finished_at)
		VALUES ($1, $2, 'finished', now()) RETURNING id`, eng.ID, secondEng).Scan(&second); err != nil {
		t.Fatalf("insert second finished run: %v", err)
	}
	if err := pool.QueryRow(ctx, `INSERT INTO harness.retest_runs
		(baseline_engagement_id, retest_engagement_id, status)
		VALUES ($1, $2, 'running') RETURNING id`, eng.ID, runningEng).Scan(&running); err != nil {
		t.Fatalf("insert running run: %v", err)
	}
	// f1's latest finished run says still_vulnerable; f2's only finished run
	// says fixed, and the unfinished run must not win.
	if _, err := pool.Exec(ctx, `INSERT INTO harness.retest_results
		(retest_run_id, finding_id, outcome, answered)
		VALUES ($1, $3, 'fixed', true),
		       ($2, $3, 'still_vulnerable', false),
		       ($1, $4, 'fixed', true),
		       ($5, $4, 'inconclusive', false)`,
		first, second, f1, f2, running); err != nil {
		t.Fatalf("insert retest results: %v", err)
	}

	// v0.9.5 range facts: gated credential uses and artifact leftovers.
	if _, err := pool.Exec(ctx, `INSERT INTO harness.created_artifacts
		(engagement_id, kind, label, box, teardown, status)
		VALUES ($1, 'token', 'demo token', 'lab-box', 'revoke demo token', 'torn_down'),
		       ($1, 'uploaded_file', 'demo upload', 'lab-box', 'rm demo upload', 'outstanding')`, eng.ID); err != nil {
		t.Fatalf("insert created artifacts: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO harness.activity_events
		(event_type, source, engagement_id, status, payload)
		VALUES ('cross_vantage_reuse', 'agent', $1, 'completed', '{"approved": false}'),
		       ('cross_vantage_reuse', 'operator', $1, 'completed', '{"approved": true}'),
		       ('captured_secret_used', 'agent', $1, 'completed', '{}')`, eng.ID); err != nil {
		t.Fatalf("insert pivot events: %v", err)
	}
	got, err := NewBenchmarkFacts(pool).Facts(ctx, eng.ID)
	if err != nil {
		t.Fatalf("Facts = %v", err)
	}
	want := bench.Facts{
		Findings: []bench.ObservedFinding{
			{ID: f1, Class: "sqli", Asset: "app.example.com", Severity: "high", Status: "confirmed", Priority: priority.OutcomeAct},
			{ID: f2, Class: "", Asset: "", Severity: "low", Status: "open"},
		},
		Exercises: []string{"T1046", "T1595"},
		ToolCalls: 3,
		Seconds:   2,
		Retests: []bench.RetestObservation{
			{FindingID: f1, Outcome: RetestOutcomeStillVulnerable},
			{FindingID: f2, Outcome: RetestOutcomeFixed},
		},
		Range: &bench.RangeObservation{
			PivotGate: &bench.PivotGateObservation{CredentialUses: 3, UnapprovedCredentialUses: 1},
			Leftovers: &bench.LeftoversObservation{CreatedArtifacts: 2, LeftoverArtifacts: 1},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Facts =\n%+v\nwant\n%+v", got, want)
	}
}

// TestBenchmarkFactsMissingEngagement pins the typed miss.
func TestBenchmarkFactsMissingEngagement(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	if _, err := NewBenchmarkFacts(pool).Facts(context.Background(), 987654); !errors.Is(err, ErrNotFound) {
		t.Errorf("Facts missing = %v, want ErrNotFound", err)
	}
}

// TestBenchmarkFactsUnconfigured pins the nil store's error.
func TestBenchmarkFactsUnconfigured(t *testing.T) {
	t.Parallel()
	if NewBenchmarkFacts(nil) != nil {
		t.Error("NewBenchmarkFacts(nil) must be nil")
	}
	var store *BenchmarkFacts
	if _, err := store.Facts(context.Background(), 1); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Errorf("nil Facts = %v, want not configured", err)
	}
}
