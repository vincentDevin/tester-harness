package postgres

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func newEngagementsStore(t *testing.T) (*Engagements, *Targets, *Pool) {
	t.Helper()
	pool := newTestPool(t)
	targets := NewTargets(pool)
	engagements := NewEngagements(pool)
	engagements.SetTargets(targets)
	return engagements, targets, pool
}

// TestEngagementLifecycleRoundTrip pins the engagement spine end to end:
// Start auto-resolves the freeform target via FindOrCreateByName (TargetID
// set, TargetName denormalized), Get/List see the row, RecordFinding +
// ListFindings round-trip, Finish stamps status + finished_at
// .
func TestEngagementLifecycleRoundTrip(t *testing.T) {
	t.Parallel()
	engagements, _, _ := newEngagementsStore(t)
	ctx := context.Background()

	started, err := engagements.Start(ctx, Engagement{
		Name:   "first sweep",
		Target: "app.example",
		RoleID: "Default",
		Scope:  json.RawMessage(`{"cidrs":["10.0.0.0/24"]}`),
	})
	if err != nil {
		t.Fatalf("Start = %v, want nil", err)
	}
	if !started.TargetID.Valid {
		t.Fatal("TargetID not set — Start must auto-find-or-create the target")
	}
	if started.Status != "in_progress" || started.TargetName == "" {
		t.Errorf("started = %+v, want in_progress with denormalized TargetName", started)
	}

	got, err := engagements.Get(ctx, started.ID)
	if err != nil {
		t.Fatalf("Get = %v, want nil", err)
	}
	if got.Name != "first sweep" || got.Target != "app.example" || got.RoleID != "Default" {
		t.Errorf("Get = %+v, want the started engagement back", got)
	}

	list, total, err := engagements.List(ctx, "", "", nil, 10, 0)
	if err != nil {
		t.Fatalf("List = %v, want nil", err)
	}
	if total != 1 || len(list) != 1 || list[0].ID != started.ID {
		t.Errorf("List = (%d rows, total %d), want exactly the one engagement", len(list), total)
	}

	findingID, createdAt, err := engagements.RecordFinding(ctx, RecordFindingInput{
		EngagementID: started.ID,
		TargetID:     started.TargetID,
		Title:        "SQLi in /login",
		Severity:     "HIGH",
		Fingerprint:  "sqli-login-1",
		Evidence:     map[string]any{"param": "username"},
	})
	if err != nil {
		t.Fatalf("RecordFinding = %v, want nil", err)
	}
	if findingID == 0 || createdAt.IsZero() {
		t.Errorf("RecordFinding = (id %d, at %v), want real id + timestamp", findingID, createdAt)
	}

	findings, err := engagements.ListFindings(ctx, started.ID)
	if err != nil {
		t.Fatalf("ListFindings = %v, want nil", err)
	}
	if len(findings) != 1 || findings[0].Title != "SQLi in /login" || findings[0].Severity != "HIGH" {
		t.Errorf("findings = %+v, want the recorded finding", findings)
	}

	finished, err := engagements.Finish(ctx, started.ID, "complete", nil)
	if err != nil {
		t.Fatalf("Finish = %v, want nil", err)
	}
	if finished.Status != "complete" || finished.FinishedAt == nil {
		t.Errorf("finished = %+v, want complete with FinishedAt stamped", finished)
	}
}

// TestEngagementsRequireTargetsWired pins the nil-seam contract the
// composition root relies on: Start without SetTargets is a hard, descriptive
// error.
func TestEngagementsRequireTargetsWired(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	engagements := NewEngagements(pool) // deliberately no SetTargets

	_, err := engagements.Start(context.Background(), Engagement{Name: "x", Target: "y.example"})
	if err == nil {
		t.Fatal("Start without SetTargets = nil error, want wiring error")
	}
	if !strings.Contains(err.Error(), "targets dependency not wired") {
		t.Errorf("error = %q, want the wiring message", err)
	}
}

// TestEngagementTargetIDNotNull pins migration 0010's invariant at the
// schema level: engagements and vulnerabilities reject NULL target_id
// (SQLSTATE 23502) — the anchor-entity guarantee everything
// builds on.
func TestEngagementTargetIDNotNull(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	ctx := context.Background()

	_, err := pool.Exec(ctx,
		"INSERT INTO harness.engagements (name, target, status, target_id) VALUES ('x', 'y', 'in_progress', NULL)")
	if err == nil || !strings.Contains(err.Error(), "23502") {
		t.Errorf("engagements NULL target_id error = %v, want SQLSTATE 23502 not-null violation", err)
	}

	_, err = pool.Exec(ctx,
		"INSERT INTO harness.vulnerabilities (engagement_id, target_id, fingerprint, title, severity) VALUES (NULL, NULL, 'f', 't', 'HIGH')")
	if err == nil || !strings.Contains(err.Error(), "23502") {
		t.Errorf("vulnerabilities NULL target_id error = %v, want SQLSTATE 23502 not-null violation", err)
	}
}

// TestListKillChainEdges pins the ordering the derived attack path depends on:
// two reads of unchanged data must return the same rows in the same order, or
// C5's reproducibility claim rests on nothing.
func TestListKillChainEdges(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	store := NewEngagements(pool)
	store.SetTargets(NewTargets(pool))
	ctx := context.Background()

	eng, err := store.Start(ctx, Engagement{Name: "c5-edges", Target: "c5.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	var ids []int64
	for _, s := range []struct{ title, fp string }{
		{"Foothold", "fp-c5-1"}, {"Credential reuse", "fp-c5-2"}, {"Domain admin", "fp-c5-3"},
	} {
		id, _, err := store.RecordFinding(ctx, RecordFindingInput{
			EngagementID: eng.ID, TargetID: eng.TargetID,
			Title: s.title, Severity: "HIGH", Fingerprint: s.fp,
		})
		if err != nil {
			t.Fatalf("RecordFinding %s: %v", s.title, err)
		}
		ids = append(ids, id)
	}

	if _, err := store.LinkFindings(ctx, eng.ID, ids[0], ids[1], "enables", "dumped hashes"); err != nil {
		t.Fatalf("LinkFindings: %v", err)
	}
	if _, err := store.LinkFindings(ctx, eng.ID, ids[1], ids[2], "escalates_via", ""); err != nil {
		t.Fatalf("LinkFindings: %v", err)
	}

	first, err := store.ListKillChainEdges(ctx, eng.ID)
	if err != nil {
		t.Fatalf("ListKillChainEdges: %v", err)
	}
	if len(first) != 2 {
		t.Fatalf("edges = %d, want 2", len(first))
	}
	if first[0].Relation != "enables" || first[0].Notes != "dumped hashes" {
		t.Errorf("first edge = %+v", first[0])
	}
	if first[1].Relation != "escalates_via" || first[1].Notes != "" {
		t.Errorf("second edge = %+v", first[1])
	}

	second, err := store.ListKillChainEdges(ctx, eng.ID)
	if err != nil {
		t.Fatalf("ListKillChainEdges (repeat): %v", err)
	}
	for i := range first {
		if first[i] != second[i] {
			t.Fatalf("edge order is not stable: %+v vs %+v", first, second)
		}
	}

	// A different engagement's edges never leak in.
	other, err := store.Start(ctx, Engagement{Name: "c5-other", Target: "other.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatalf("Start other: %v", err)
	}
	if got, err := store.ListKillChainEdges(ctx, other.ID); err != nil || len(got) != 0 {
		t.Errorf("edges for an unrelated engagement = %v (err %v)", got, err)
	}
}
