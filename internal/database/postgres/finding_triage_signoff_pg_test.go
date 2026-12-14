package postgres

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"tester-harness/internal/findings"
)

func TestTriageSigned(t *testing.T) {
	t.Parallel()
	f := newSignoffFixture(t, "triage-sign")
	ctx := context.Background()
	engs := NewEngagements(f.pool)
	var id int64
	if err := f.pool.QueryRow(ctx, `INSERT INTO harness.vulnerabilities (engagement_id, target_id, title, severity, fingerprint)
		SELECT id, target_id, 'Weak TLS', 'low', 'fp-tls' FROM harness.engagements WHERE id = $1 RETURNING id`, f.eng.ID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if _, err := engs.PrepareTriage(ctx, PrepareTriageInput{FindingID: id, Operator: "alice", KeyID: f.keyID, To: findings.Confirmed}); !errors.Is(err, ErrTriageRefused) {
		t.Errorf("a move that is not signed cannot be prepared: %v", err)
	}
	p, err := engs.PrepareTriage(ctx, PrepareTriageInput{FindingID: id, Operator: "alice", KeyID: f.keyID, To: findings.AcceptedRisk, Note: "legacy clients"})
	if err != nil || p.Statement.Kind != SignoffKindRiskAcceptance || p.Statement.EngagementID != f.eng.ID {
		t.Fatalf("prepared = %+v %v", p.Statement, err)
	}
	env := mustSign(t, f.priv, p.Statement)
	if _, err := engs.TriageSigned(ctx, id, findings.AcceptedRisk, "something else", env, time.Time{}); !errors.Is(err, ErrSignoffStale) {
		t.Errorf("a note other than the signed one = %v", err)
	}
	ev, err := engs.TriageSigned(ctx, id, findings.AcceptedRisk, "legacy clients", env, time.Time{})
	if err != nil || ev.Actor != "alice" || ev.SignoffID == nil || ev.ToStatus != findings.AcceptedRisk {
		t.Fatalf("signed triage = %+v %v", ev, err)
	}
	if g, _ := engs.GetFinding(ctx, id); g.Status != findings.AcceptedRisk || g.AcceptedRiskRationale != "legacy clients" {
		t.Errorf("finding = %+v", g)
	}
	s := NewSignoffs(f.pool)
	if v := verifyOK(t, s, *ev.SignoffID); !v.Valid || v.Kind != SignoffKindRiskAcceptance {
		t.Fatalf("replay = %+v", v)
	}
	// Rewriting the stored move shows in the replay.
	f.exec(t, `UPDATE harness.finding_events SET note = 'edited' WHERE id = $1`, ev.ID)
	if v := verifyOK(t, s, *ev.SignoffID); !slices.Equal(v.Failed(), []string{CheckSubject}) {
		t.Errorf("after rewriting the note: %v", v.Failed())
	}
	f.exec(t, `UPDATE harness.finding_events SET note = 'legacy clients' WHERE id = $1`, ev.ID)

	// Carried into a later engagement, the dismissal names its source and the
	// sign-off behind it, and the replay still reads the signed move itself.
	later, err := f.engs.Start(ctx, Engagement{Name: "triage-sign-2", Target: "triage-sign.example.com", Scope: []byte(`{"hostnames":["agent.example.com"]}`)})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := engs.RecordFindingOutcome(ctx, RecordFindingInput{EngagementID: later.ID,
		TargetID: uuid.NullUUID{UUID: uuid.MustParse(later.TargetIDString()), Valid: true}, Title: "Weak TLS", Severity: "low", Fingerprint: "fp-tls"})
	if err != nil {
		t.Fatal(err)
	}
	if evs, _ := engs.FindingEvents(ctx, rec.ID); len(evs) != 1 || evs[0].SignoffID == nil || *evs[0].SignoffID != *ev.SignoffID ||
		evs[0].SourceFindingID == nil || *evs[0].SourceFindingID != id {
		t.Fatalf("inherited = %+v", evs)
	}
	if v := verifyOK(t, s, *ev.SignoffID); !v.Valid {
		t.Errorf("replay after the carry-over: %v", v.Failed())
	}

	// Reopening is signed as the same kind of decision.
	p, err = engs.PrepareTriage(ctx, PrepareTriageInput{FindingID: id, Operator: "alice", KeyID: f.keyID, To: findings.Open, Note: "clients upgraded"})
	if err != nil || p.Statement.Kind != SignoffKindRiskAcceptance {
		t.Fatalf("prepared reopen = %+v %v", p.Statement, err)
	}
	if _, err := engs.TriageSigned(ctx, id, findings.Confirmed, "", mustSign(t, f.priv, p.Statement), time.Time{}); !errors.Is(err, ErrTriageRefused) {
		t.Errorf("an unsigned kind of move through the signed path = %v", err)
	}
	if _, err := engs.TriageSigned(ctx, 987654, findings.Open, "", env, time.Time{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing finding = %v", err)
	}

	var nilEngs *Engagements
	if _, err := nilEngs.PrepareTriage(ctx, PrepareTriageInput{}); err == nil {
		t.Error("nil PrepareTriage")
	}
	if _, err := nilEngs.TriageSigned(ctx, id, findings.Open, "", env, time.Time{}); err == nil {
		t.Error("nil TriageSigned")
	}
}
