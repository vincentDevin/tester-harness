package postgres

import (
	"context"
	"errors"
	"testing"

	"tester-harness/internal/findings"
)

func triageFinding(t *testing.T) (*Engagements, *Pool, int64, int64) {
	t.Helper()
	engs, _, pool := newEngagementsStore(t)
	eng, err := engs.Start(context.Background(), Engagement{Name: "triage", Target: "app.example.com", Scope: []byte(`{"allow_hostnames":["app.example.com"]}`)})
	if err != nil {
		t.Fatal(err)
	}
	var id int64
	if err := pool.QueryRow(context.Background(), `INSERT INTO harness.vulnerabilities (engagement_id, target_id, title, severity, fingerprint)
		SELECT id, target_id, 'SQL injection', 'high', 'fp-1' FROM harness.engagements WHERE id = $1 RETURNING id`, eng.ID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return engs, pool, eng.ID, id
}

func fixVerified(t *testing.T, pool *Pool, id int64) bool {
	t.Helper()
	var v bool
	if err := pool.QueryRow(context.Background(), `SELECT fix_verified_at IS NOT NULL FROM harness.vulnerabilities WHERE id = $1`, id).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestTriageMovesAndHistory(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	engs, pool, engID, id := triageFinding(t)
	move := func(to, kind, actor string) error {
		_, err := engs.Triage(ctx, id, TriageInput{To: to, ActorKind: kind, Actor: actor, EngagementID: engID})
		return err
	}

	// An illegal move changes nothing.
	if err := move(findings.Confirmed, findings.ActorRetest, "retest:1"); !errors.Is(err, ErrTriageRefused) {
		t.Fatalf("retest open→confirmed = %v, want refused", err)
	}
	if f, _ := engs.GetFinding(ctx, id); f.Status != findings.Open {
		t.Fatalf("a refused move changed the status to %q", f.Status)
	}
	// Another engagement's actor is refused.
	if _, err := engs.Triage(ctx, id, TriageInput{To: findings.Confirmed, ActorKind: findings.ActorExploit, Actor: "exploit:9", EngagementID: engID + 1}); !errors.Is(err, ErrTriageRefused) {
		t.Fatalf("cross-engagement move = %v", err)
	}

	steps := []struct{ to, kind, actor string }{
		{findings.Confirmed, findings.ActorExploit, "exploit:1"},
		{findings.Remediated, findings.ActorOperator, "alice"},
		{findings.Remediated, findings.ActorRetest, "retest:1"},
	}
	for _, s := range steps {
		if err := move(s.to, s.kind, s.actor); err != nil {
			t.Fatalf("%s → %s: %v", s.actor, s.to, err)
		}
	}
	if !fixVerified(t, pool, id) {
		t.Fatal("a retest that finds the fix must verify it")
	}
	if err := move(findings.Open, findings.ActorOperator, "alice"); !errors.Is(err, ErrTriageRefused) {
		t.Errorf("withdrawing a verified fix = %v, want refused", err)
	}
	ev, err := engs.Triage(ctx, id, TriageInput{To: findings.Confirmed, ActorKind: findings.ActorExploit, Actor: "exploit:2", Note: "came back"})
	if err != nil || ev.Kind != FindingEventRegression {
		t.Fatalf("regression = %+v %v", ev, err)
	}
	if fixVerified(t, pool, id) {
		t.Error("a regression must clear the verified fix")
	}

	evs, err := engs.FindingEvents(ctx, id)
	if err != nil || len(evs) != 4 {
		t.Fatalf("history = %+v %v", evs, err)
	}
	if evs[0].FromStatus != findings.Open || evs[3].Kind != FindingEventRegression || evs[3].Note != "came back" || evs[1].Actor != "alice" {
		t.Errorf("history = %+v", evs)
	}

	if _, err := engs.Triage(ctx, 987654, TriageInput{To: findings.Confirmed, ActorKind: findings.ActorExploit}); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing finding = %v", err)
	}
	if _, err := engs.RecordProofHeld(ctx, id, engID+1, "exploit:3", ""); !errors.Is(err, ErrTriageRefused) {
		t.Errorf("proof held from another engagement = %v", err)
	}
	if ev, err := engs.RecordProofHeld(ctx, id, engID, "exploit:3", "held"); err != nil || ev.FromStatus != ev.ToStatus || ev.Kind != FindingEventProofHeld {
		t.Errorf("proof held = %+v %v", ev, err)
	}
}

func TestTriageNilAndClosed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	var nilEngs *Engagements
	if _, err := nilEngs.Triage(ctx, 1, TriageInput{}); err == nil {
		t.Error("nil Triage")
	}
	if _, err := nilEngs.RecordProofHeld(ctx, 1, 1, "", ""); err == nil {
		t.Error("nil RecordProofHeld")
	}
	if _, err := nilEngs.FindingEvents(ctx, 1); err == nil {
		t.Error("nil FindingEvents")
	}
	closed := NewEngagements(covbClosedPool(t))
	if _, err := closed.Triage(ctx, 1, TriageInput{}); err == nil {
		t.Error("closed Triage")
	}
	if _, err := closed.RecordProofHeld(ctx, 1, 1, "", ""); err == nil {
		t.Error("closed RecordProofHeld")
	}
	if _, err := closed.FindingEvents(ctx, 1); err == nil {
		t.Error("closed FindingEvents")
	}
}
