package postgres

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"tester-harness/internal/catalogue"
	"tester-harness/internal/priority"
)

// seedPriorityFinding starts an engagement, records one finding on it and
// returns a priority store over the same pool, so each test gets an isolated
// fixture.
func seedPriorityFinding(t *testing.T, name, vector, title string) (*FindingPriority, *Pool, Engagement, int64) {
	t.Helper()
	pool := newTestPool(t)
	eng := NewEngagements(pool)
	eng.SetTargets(NewTargets(pool))
	e, err := eng.Start(context.Background(), Engagement{
		Name: name, Target: name + ".example.com", Scope: []byte(`{}`),
	})
	if err != nil {
		t.Fatalf("Start engagement: %v", err)
	}
	id, _, err := eng.RecordFinding(context.Background(), RecordFindingInput{
		EngagementID: e.ID,
		TargetID:     e.TargetID,
		Title:        title,
		Severity:     "high",
		Fingerprint:  "fp-" + name,
		CVSSVector:   vector,
	})
	if err != nil {
		t.Fatalf("RecordFinding: %v", err)
	}
	return NewFindingPriority(pool), pool, e, id
}

func TestFindingPriorityFirstDecisionPersists(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	vector := "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
	fp, _, _, id := seedPriorityFinding(t, "fp-first", vector, "Information disclosure")

	ch, err := fp.Recompute(ctx, id)
	if err != nil {
		t.Fatalf("Recompute: %v", err)
	}
	if !ch.Changed || !ch.First {
		t.Fatalf("first recompute: changed=%v first=%v, want both true", ch.Changed, ch.First)
	}
	if ch.Previous != nil {
		t.Errorf("first recompute reports a previous decision: %+v", ch.Previous)
	}
	if ch.Current.ComputedAt.IsZero() {
		t.Error("computed_at was not set")
	}

	// The store must persist exactly what the engine decided over the same
	// signals: this is a persistence test, not a re-test of the policy.
	want := priority.Decide(priority.Assess(priority.Signals{CVSSVector: vector}).Inputs)
	latest, err := fp.LatestFor(ctx, id)
	if err != nil {
		t.Fatalf("LatestFor: %v", err)
	}
	if latest.ID != ch.Current.ID {
		t.Errorf("latest id = %d, want the row just written %d", latest.ID, ch.Current.ID)
	}
	if latest.Outcome != want.Outcome {
		t.Errorf("outcome = %q, want %q", latest.Outcome, want.Outcome)
	}
	if latest.Inputs != want.Inputs {
		t.Errorf("input tuple = %+v, want %+v", latest.Inputs, want.Inputs)
	}
	if latest.MatchedRule != want.Rule.String() {
		t.Errorf("matched rule = %q, want %q", latest.MatchedRule, want.Rule.String())
	}
	if latest.PolicyVersion != want.Policy {
		t.Errorf("policy version = %q, want %q", latest.PolicyVersion, want.Policy)
	}

	hist, err := fp.HistoryFor(ctx, id, 0)
	if err != nil {
		t.Fatalf("HistoryFor: %v", err)
	}
	if len(hist) != 1 {
		t.Fatalf("history length = %d, want 1", len(hist))
	}
}

func TestFindingPriorityRecomputeIsIdempotent(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	fp, _, _, id := seedPriorityFinding(t, "fp-idem", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "RCE")

	first, err := fp.Recompute(ctx, id)
	if err != nil {
		t.Fatalf("first Recompute: %v", err)
	}
	second, err := fp.Recompute(ctx, id)
	if err != nil {
		t.Fatalf("second Recompute: %v", err)
	}
	if second.Changed {
		t.Error("re-deciding unchanged signals wrote a new row")
	}
	if second.Current.ID != first.Current.ID {
		t.Errorf("idempotent recompute returned row %d, want the existing %d", second.Current.ID, first.Current.ID)
	}
	hist, err := fp.HistoryFor(ctx, id, 0)
	if err != nil {
		t.Fatalf("HistoryFor: %v", err)
	}
	if len(hist) != 1 {
		t.Fatalf("history length = %d after an idempotent recompute, want 1", len(hist))
	}
}

func TestFindingPriorityRecomputeAppendsOnChange(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	// A vector that, with no proof, reads as a lower exploitation and partial
	// impact; a succeeded session-opening attempt raises both.
	fp, pool, e, id := seedPriorityFinding(t, "fp-change", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N", "Weak SSH auth")

	first, err := fp.Recompute(ctx, id)
	if err != nil {
		t.Fatalf("first Recompute: %v", err)
	}

	authID := seedAuthorization(t, pool, strings.Repeat("d", 64))
	if _, err := NewExploitAttempts(pool).Record(ctx, RecordAttemptInput{
		EngagementID:    e.ID,
		FindingID:       &id,
		TargetAsset:     "10.0.0.9:22",
		Technique:       "exploit/multi/ssh/sshexec",
		Mode:            AttemptModeExecuted,
		Outcome:         OutcomeSucceeded,
		PredicateKind:   "session_opened",
		AuthorizationID: &authID,
	}); err != nil {
		t.Fatalf("record succeeded attempt: %v", err)
	}

	second, err := fp.Recompute(ctx, id)
	if err != nil {
		t.Fatalf("Recompute after proof: %v", err)
	}
	if !second.Changed {
		t.Fatal("a succeeded exploit did not change the decision")
	}
	if second.First {
		t.Error("second recompute marked as the first")
	}
	if second.Previous == nil || second.Previous.ID != first.Current.ID {
		t.Errorf("previous decision not retained: %+v", second.Previous)
	}
	if second.Current.Inputs.Exploitation != priority.ExploitationProven {
		t.Errorf("exploitation = %q, want proven after a session-opening proof", second.Current.Inputs.Exploitation)
	}
	if !slices.Contains(second.ChangedInputs, "exploitation") {
		t.Errorf("changed inputs = %v, want exploitation among them", second.ChangedInputs)
	}

	hist, err := fp.HistoryFor(ctx, id, 0)
	if err != nil {
		t.Fatalf("HistoryFor: %v", err)
	}
	if len(hist) != 2 {
		t.Fatalf("history length = %d, want 2 (the prior decision retained)", len(hist))
	}
	if hist[0].ID != second.Current.ID {
		t.Error("history is not newest-first")
	}

	// Limiting the history returns only the newest row.
	one, err := fp.HistoryFor(ctx, id, 1)
	if err != nil {
		t.Fatalf("HistoryFor(limit 1): %v", err)
	}
	if len(one) != 1 || one[0].ID != second.Current.ID {
		t.Errorf("limited history = %+v, want only the newest row", one)
	}
}

func TestFindingPriorityUsesCatalogueModule(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	// The finding names a CVE the catalogue has a module for; with no proof,
	// that module is what makes the weakness proof-of-concept exploitable.
	fp, pool, _, id := seedPriorityFinding(t, "fp-cat",
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		"Unpatched SMB, CVE-2017-0144")
	if _, err := NewExploitCatalogue(pool).Replace(ctx, catalogue.SourceMetasploit, sampleEntries("6.5.2@sha256:fp")); err != nil {
		t.Fatalf("seed catalogue: %v", err)
	}

	ch, err := fp.Recompute(ctx, id)
	if err != nil {
		t.Fatalf("Recompute: %v", err)
	}
	if ch.Current.Inputs.Exploitation != priority.ExploitationPoC {
		t.Errorf("exploitation = %q, want poc (a catalogue module names its CVE)", ch.Current.Inputs.Exploitation)
	}
}

func TestFindingPriorityUnknownFinding(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool := newTestPool(t)
	fp := NewFindingPriority(pool)

	if _, err := fp.LatestFor(ctx, 999999); !errors.Is(err, ErrNotFound) {
		t.Errorf("LatestFor unknown finding = %v, want ErrNotFound", err)
	}
	if _, err := fp.Recompute(ctx, 999999); !errors.Is(err, ErrNotFound) {
		t.Errorf("Recompute unknown finding = %v, want ErrNotFound", err)
	}
	hist, err := fp.HistoryFor(ctx, 999999, 0)
	if err != nil {
		t.Fatalf("HistoryFor unknown finding: %v", err)
	}
	if len(hist) != 0 {
		t.Errorf("history for an unknown finding = %d rows, want none", len(hist))
	}
}

func TestFindingPriorityCascadesWithFinding(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	fp, pool, _, id := seedPriorityFinding(t, "fp-cascade", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "RCE")
	if _, err := fp.Recompute(ctx, id); err != nil {
		t.Fatalf("Recompute: %v", err)
	}

	if _, err := pool.Exec(ctx, `DELETE FROM harness.vulnerabilities WHERE id = $1`, id); err != nil {
		t.Fatalf("delete finding: %v", err)
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM harness.finding_priority WHERE finding_id = $1`, id).Scan(&n); err != nil {
		t.Fatalf("count priority rows: %v", err)
	}
	if n != 0 {
		t.Errorf("priority rows after finding delete = %d, want 0 (ON DELETE CASCADE)", n)
	}
}
