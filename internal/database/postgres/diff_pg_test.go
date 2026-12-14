package postgres

import (
	"context"
	"testing"
)

// diffFixture starts two engagements on one target and records findings so
// the fingerprint sets overlap: fp-persist in both, fp-fixed only in the
// baseline, fp-new only in the current.
func diffFixture(t *testing.T, pool *Pool) (*Engagements, Engagement, Engagement, map[string]int64) {
	t.Helper()
	ctx := context.Background()
	engagements := NewEngagements(pool)
	engagements.SetTargets(NewTargets(pool))

	baseline, err := engagements.Start(ctx, Engagement{Name: "baseline", Target: "diff.example"})
	if err != nil {
		t.Fatalf("start baseline: %v", err)
	}
	current, err := engagements.Start(ctx, Engagement{Name: "current", Target: "diff.example"})
	if err != nil {
		t.Fatalf("start current: %v", err)
	}

	ids := map[string]int64{}
	record := func(eng Engagement, fp, title, severity string) {
		t.Helper()
		id, _, err := engagements.RecordFinding(ctx, RecordFindingInput{
			EngagementID: eng.ID, TargetID: eng.TargetID,
			Title: title, Severity: severity, Fingerprint: fp,
		})
		if err != nil {
			t.Fatalf("record %s on %s: %v", fp, eng.Name, err)
		}
		ids[eng.Name+"/"+fp] = id
	}
	record(baseline, "fp-persist", "still broken", "HIGH")
	record(baseline, "fp-fixed", "was fixed", "MEDIUM")
	record(current, "fp-persist", "still broken", "HIGH")
	record(current, "fp-new", "regression", "CRITICAL")
	return engagements, baseline, current, ids
}

// TestDiffEngagements pins the recursive-CTE diff the audit names among the
// riskiest untested SQL: fingerprint-set comparison into fixed / new /
// persisted buckets with severity counts.
func TestDiffEngagements(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	engagements, baseline, current, _ := diffFixture(t, pool)

	diff, err := engagements.DiffEngagements(context.Background(), baseline.ID, current.ID)
	if err != nil {
		t.Fatalf("DiffEngagements = %v, want nil", err)
	}
	if diff.BaselineID != baseline.ID || diff.CurrentID != current.ID {
		t.Errorf("ids = (%d, %d), want (%d, %d)", diff.BaselineID, diff.CurrentID, baseline.ID, current.ID)
	}
	if len(diff.NotReobserved) != 1 || diff.NotReobserved[0].Fingerprint != "fp-fixed" {
		t.Errorf("NotReobserved = %+v, want exactly fp-fixed", diff.NotReobserved)
	}
	if len(diff.New) != 1 || diff.New[0].Fingerprint != "fp-new" {
		t.Errorf("New = %+v, want exactly fp-new", diff.New)
	}
	if len(diff.Persisted) != 1 || diff.Persisted[0].Fingerprint != "fp-persist" {
		t.Errorf("Persisted = %+v, want exactly fp-persist", diff.Persisted)
	}
	if len(diff.Counts) == 0 {
		t.Error("Counts empty, want per-severity counters")
	}
}

// TestTraverseKillChain pins the finding-link graph walk: A->B->C traversal
// from the root, depth limiting, and that unlinked findings stay out
// .
func TestTraverseKillChain(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	engagements, _, current, ids := diffFixture(t, pool)
	ctx := context.Background()

	// Chain: persist -> new (enabled_by), plus a third linked finding.
	third, _, err := engagements.RecordFinding(ctx, RecordFindingInput{
		EngagementID: current.ID, TargetID: current.TargetID,
		Title: "pivot", Severity: "HIGH", Fingerprint: "fp-pivot",
	})
	if err != nil {
		t.Fatalf("record pivot: %v", err)
	}
	root := ids["current/fp-persist"]
	mid := ids["current/fp-new"]
	if _, err := engagements.LinkFindings(ctx, current.ID, root, mid, "enables", "foothold"); err != nil {
		t.Fatalf("link root->mid: %v", err)
	}
	if _, err := engagements.LinkFindings(ctx, current.ID, mid, third, "enables", "pivot"); err != nil {
		t.Fatalf("link mid->third: %v", err)
	}

	nodes, err := engagements.TraverseKillChain(ctx, root, 5)
	if err != nil {
		t.Fatalf("TraverseKillChain = %v, want nil", err)
	}
	if len(nodes) != 3 {
		t.Fatalf("nodes = %d (%+v), want 3 (root + two hops)", len(nodes), nodes)
	}

	// Depth 1: the third hop must drop off.
	shallow, err := engagements.TraverseKillChain(ctx, root, 1)
	if err != nil {
		t.Fatalf("TraverseKillChain(depth 1) = %v, want nil", err)
	}
	if len(shallow) >= len(nodes) {
		t.Errorf("depth-1 nodes = %d, want fewer than the full chain's %d", len(shallow), len(nodes))
	}
}
