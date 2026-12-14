package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"tester-harness/internal/attest"
	"tester-harness/internal/findings"
	"tester-harness/internal/subject"
)

// Statement kinds of an operator's signed triage: setting a finding aside as
// an accepted risk or a false positive, or reopening one that was.
const (
	SignoffKindRiskAcceptance = "risk_acceptance"
	SignoffKindFalsePositive  = "false_positive"
)

// TriageSubject is what an operator signs to move a finding: this finding,
// from this status to that one, for this reason.
type TriageSubject = subject.Triage

// triageKind is the statement kind that signs a move, or false when the move
// is not one that is signed.
func triageKind(from, to string) (string, bool) {
	switch {
	case !findings.NeedsSignature(from, to):
		return "", false
	case to == findings.AcceptedRisk || from == findings.AcceptedRisk:
		return SignoffKindRiskAcceptance, true
	default:
		return SignoffKindFalsePositive, true
	}
}

func triageSubject(findingID, engID int64, fingerprint, from, to, note string) TriageSubject {
	return subject.NewTriage(findingID, engID, fingerprint, from, to, note)
}

// PrepareTriageInput asks for the statement an operator signs to move a
// finding.
type PrepareTriageInput struct {
	FindingID   int64
	Operator    string
	KeyID       string
	Attestation string
	To          string
	Note        string
	At          time.Time
}

// PrepareTriage builds the statement that moves a finding. It stores nothing.
func (e *Engagements) PrepareTriage(ctx context.Context, in PrepareTriageInput) (PreparedSignoff, error) {
	if e == nil {
		return PreparedSignoff{}, errors.New("engagements store: postgres not configured")
	}
	f, err := e.GetFinding(ctx, in.FindingID)
	if err != nil {
		return PreparedSignoff{}, err
	}
	kind, ok := triageKind(f.Status, in.To)
	if !ok {
		return PreparedSignoff{}, fmt.Errorf("%w: moving a finding from %s to %s is not a signed decision", ErrTriageRefused, f.Status, in.To)
	}
	subject := triageSubject(f.ID, f.EngagementID, f.Fingerprint, f.Status, in.To, in.Note)
	attestation := strings.TrimSpace(in.Attestation)
	if attestation == "" {
		attestation = fmt.Sprintf("finding #%d: %s to %s", f.ID, f.Status, in.To)
	}
	p, err := prepareStatement(ctx, e.pool, NewOperators(e.pool), statementRequest{
		Operator: in.Operator, KeyID: in.KeyID, Attestation: attestation, Kind: kind,
		EngagementID: f.EngagementID, Subject: subject, At: in.At,
	})
	if err != nil {
		return PreparedSignoff{}, err
	}
	p.Summary = fmt.Sprintf("Finding #%d %q on engagement %d: %s to %s, signed by %s with key %s",
		f.ID, f.Title, f.EngagementID, f.Status, in.To, p.Statement.Operator, p.Statement.KeyID)
	return p, nil
}

// TriageSigned moves a finding with an operator's signed statement, in one
// transaction with the stored sign-off. The mover is the verified operator.
func (e *Engagements) TriageSigned(ctx context.Context, findingID int64, to, note string, env attest.Envelope, at time.Time) (FindingEvent, error) {
	if e == nil {
		return FindingEvent{}, errors.New("engagements store: postgres not configured")
	}
	if at.IsZero() {
		at = time.Now()
	}
	tx, err := e.pool.Begin(ctx)
	if err != nil {
		return FindingEvent{}, fmt.Errorf("signed triage: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	engID, from, fixVerified, err := lockFinding(ctx, tx, findingID, 0)
	if err != nil {
		return FindingEvent{}, err
	}
	kind, ok := triageKind(from, to)
	if !ok {
		return FindingEvent{}, fmt.Errorf("%w: moving a finding from %s to %s is not a signed decision", ErrTriageRefused, from, to)
	}
	var fingerprint string
	if err := tx.QueryRow(ctx, `SELECT fingerprint FROM harness.vulnerabilities WHERE id = $1`, findingID).Scan(&fingerprint); err != nil {
		return FindingEvent{}, fmt.Errorf("signed triage: %w", err)
	}
	v, err := verifySignoff(ctx, tx, env, kind, engID, triageSubject(findingID, engID, fingerprint, from, to, note), at)
	if err != nil {
		return FindingEvent{}, err
	}
	row, err := v.input(env)
	if err != nil {
		return FindingEvent{}, err
	}
	sf, err := NewSignoffs(e.pool).Insert(ctx, tx, row)
	if err != nil {
		return FindingEvent{}, err
	}
	ev, err := triageTx(ctx, tx, findingID, engID, from, fixVerified,
		TriageInput{To: to, ActorKind: findings.ActorOperator, Actor: v.operator.Handle, Note: note}, &sf.ID)
	if err != nil {
		return FindingEvent{}, err
	}
	return ev, tx.Commit(ctx)
}

// triageSubjectFor recomputes a signed triage's subject from the move it
// made and the finding it moved.
func (s *Signoffs) triageSubjectFor(ctx context.Context, signoffID, engagementID int64) (TriageSubject, error) {
	var (
		findingID, engID       int64
		from, to, note, fprint string
	)
	// The signed move itself, not a dismissal carried over under its sign-off.
	err := s.pool.QueryRow(ctx, `SELECT ev.finding_id, ev.engagement_id, ev.from_status, ev.to_status, ev.note, v.fingerprint
		FROM harness.finding_events ev JOIN harness.vulnerabilities v ON v.id = ev.finding_id
		WHERE ev.signoff_id = $1 AND ev.kind = 'status_changed'`, signoffID).Scan(&findingID, &engID, &from, &to, &note, &fprint)
	if errors.Is(err, pgx.ErrNoRows) {
		return TriageSubject{}, errors.New("no triage move references this sign-off")
	}
	if err != nil {
		return TriageSubject{}, fmt.Errorf("load the signed triage move: %w", err)
	}
	if engID != engagementID {
		return TriageSubject{}, fmt.Errorf("finding %d belongs to engagement %d, not %d", findingID, engID, engagementID)
	}
	return triageSubject(findingID, engID, fprint, from, to, note), nil
}
