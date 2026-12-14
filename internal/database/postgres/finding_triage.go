package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"tester-harness/internal/findings"
)

// Kinds of finding events.
const (
	FindingEventStatusChanged = "status_changed"
	FindingEventRegression    = "regression"
	FindingEventProofHeld     = "proof_held"
	FindingEventReRecorded    = "re_recorded"
	FindingEventInherited     = "inherited"
	FindingEventOwnerChanged  = "owner_changed"
	FindingEventDueChanged    = "due_date_changed"

	// FindingActorRecord is recording itself, when it adds to a finding.
	FindingActorRecord = "record"
)

// ErrTriageRefused is returned for a move the triage model does not allow,
// or one made from another engagement.
var ErrTriageRefused = errors.New("triage refused")

// FindingEvent is one entry in a finding's triage history.
type FindingEvent struct {
	ID           int64  `json:"id"`
	FindingID    int64  `json:"finding_id"`
	EngagementID int64  `json:"engagement_id"`
	Kind         string `json:"kind"`
	FromStatus   string `json:"from_status"`
	ToStatus     string `json:"to_status"`
	ActorKind    string `json:"actor_kind"`
	Actor        string `json:"actor"`
	Note         string `json:"note,omitempty"`
	// FromValue and ToValue are the owner or due date an assignment changed;
	// the status columns then hold the finding's status, unchanged.
	FromValue string `json:"from_value,omitempty"`
	ToValue   string `json:"to_value,omitempty"`
	// SignoffID names the operator's signed statement, for a signed move, or
	// the one behind a dismissal carried over from SourceFindingID.
	SignoffID       *int64    `json:"signoff_id,omitempty"`
	SourceFindingID *int64    `json:"source_finding_id,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
}

// TriageInput is one move of a finding by an actor.
type TriageInput struct {
	To string
	// ActorKind is one of the findings.Actor kinds; Actor names who moved it:
	// "exploit:<attempt>", "retest:<run>", or an operator's name.
	ActorKind, Actor string
	Note             string
	// EngagementID, when set, is the engagement the actor works in: a finding
	// of another engagement is refused.
	EngagementID int64
}

// Triage moves a finding to a new status in one transaction, holding the
// finding's row so concurrent moves are applied one after the other. A retest
// moving a finding to remediated verifies its fix; a regression clears that.
func (e *Engagements) Triage(ctx context.Context, findingID int64, in TriageInput) (FindingEvent, error) {
	if e == nil {
		return FindingEvent{}, errors.New("engagements store: postgres not configured")
	}
	tx, err := e.pool.Begin(ctx)
	if err != nil {
		return FindingEvent{}, fmt.Errorf("triage finding %d: begin: %w", findingID, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	engID, from, fixVerified, err := lockFinding(ctx, tx, findingID, in.EngagementID)
	if err != nil {
		return FindingEvent{}, err
	}
	ev, err := triageTx(ctx, tx, findingID, engID, from, fixVerified, in, nil)
	if err != nil {
		return FindingEvent{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return FindingEvent{}, fmt.Errorf("triage finding %d: commit: %w", findingID, err)
	}
	return ev, nil
}

// triageTx applies one move to a finding whose row the transaction holds.
func triageTx(ctx context.Context, tx pgx.Tx, findingID, engID int64, from string, fixVerified bool, in TriageInput, signoffID *int64) (FindingEvent, error) {
	if err := findings.Allowed(in.ActorKind, from, in.To, fixVerified); err != nil {
		return FindingEvent{}, fmt.Errorf("%w: finding %d: %w", ErrTriageRefused, findingID, err)
	}
	if in.To == findings.AcceptedRisk && strings.TrimSpace(in.Note) == "" {
		return FindingEvent{}, fmt.Errorf("%w: accepting a risk needs the reason, in the note", ErrTriageRefused)
	}
	fix := "fix_verified_at"
	switch {
	case in.ActorKind == findings.ActorRetest && in.To == findings.Remediated:
		fix = "now()"
	case findings.IsRegression(from, in.To):
		fix = "NULL"
	}
	// An accepted risk carries its reason; the note is it.
	if _, err := tx.Exec(ctx, `UPDATE harness.vulnerabilities SET status = $2, updated_at = now(), fix_verified_at = `+fix+`,
		accepted_risk_rationale = CASE WHEN $2 = 'accepted_risk' THEN $3 ELSE accepted_risk_rationale END WHERE id = $1`,
		findingID, in.To, in.Note); err != nil {
		return FindingEvent{}, fmt.Errorf("triage finding %d: %w", findingID, err)
	}
	kind := FindingEventStatusChanged
	if findings.IsRegression(from, in.To) {
		kind = FindingEventRegression
	}
	return insertFindingEvent(ctx, tx, FindingEvent{FindingID: findingID, EngagementID: engID, Kind: kind,
		FromStatus: from, ToStatus: in.To, ActorKind: in.ActorKind, Actor: in.Actor, Note: in.Note, SignoffID: signoffID})
}

// RecordProofHeld records that an exploit's proof held against a finding
// whose status stays as it is: one an operator set aside as an accepted risk
// or a false positive.
func (e *Engagements) RecordProofHeld(ctx context.Context, findingID, engagementID int64, actor, note string) (FindingEvent, error) {
	if e == nil {
		return FindingEvent{}, errors.New("engagements store: postgres not configured")
	}
	tx, err := e.pool.Begin(ctx)
	if err != nil {
		return FindingEvent{}, fmt.Errorf("proof held on finding %d: begin: %w", findingID, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	engID, status, _, err := lockFinding(ctx, tx, findingID, engagementID)
	if err != nil {
		return FindingEvent{}, err
	}
	ev, err := insertFindingEvent(ctx, tx, FindingEvent{FindingID: findingID, EngagementID: engID, Kind: FindingEventProofHeld,
		FromStatus: status, ToStatus: status, ActorKind: findings.ActorExploit, Actor: actor, Note: note})
	if err != nil {
		return FindingEvent{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return FindingEvent{}, fmt.Errorf("proof held on finding %d: commit: %w", findingID, err)
	}
	return ev, nil
}

// FindingEvents lists a finding's triage history, oldest first.
func (e *Engagements) FindingEvents(ctx context.Context, findingID int64) ([]FindingEvent, error) {
	if e == nil {
		return nil, errors.New("engagements store: postgres not configured")
	}
	return collect(ctx, e.pool, fmt.Sprintf("finding %d events", findingID), scanFindingEvent,
		`SELECT `+findingEventColumns+` FROM harness.finding_events WHERE finding_id = $1 ORDER BY id`, findingID)
}

// lockFinding holds a finding's row for the transaction and returns its
// engagement, status and whether its fix was verified.
func lockFinding(ctx context.Context, tx pgx.Tx, findingID, engagementID int64) (int64, string, bool, error) {
	var engID int64
	var status string
	var fixVerified bool
	err := tx.QueryRow(ctx, `SELECT engagement_id, status, fix_verified_at IS NOT NULL FROM harness.vulnerabilities WHERE id = $1 FOR UPDATE`,
		findingID).Scan(&engID, &status, &fixVerified)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, "", false, fmt.Errorf("finding %d %w", findingID, ErrNotFound)
	}
	if err != nil {
		return 0, "", false, fmt.Errorf("lock finding %d: %w", findingID, err)
	}
	if engagementID != 0 && engagementID != engID {
		return 0, "", false, fmt.Errorf("%w: finding %d belongs to engagement %d, not %d", ErrTriageRefused, findingID, engID, engagementID)
	}
	return engID, status, fixVerified, nil
}

const findingEventColumns = `id, finding_id, engagement_id, kind, from_status, to_status, actor_kind, actor, note,
	COALESCE(from_value, ''), COALESCE(to_value, ''), signoff_id, source_finding_id, created_at`

func insertFindingEvent(ctx context.Context, tx pgx.Tx, ev FindingEvent) (FindingEvent, error) {
	row := tx.QueryRow(ctx, `INSERT INTO harness.finding_events
		(finding_id, engagement_id, kind, from_status, to_status, actor_kind, actor, note, signoff_id, from_value, to_value, source_finding_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NULLIF($10, ''), NULLIF($11, ''), $12) RETURNING `+findingEventColumns,
		ev.FindingID, ev.EngagementID, ev.Kind, ev.FromStatus, ev.ToStatus, ev.ActorKind, ev.Actor, ev.Note, ev.SignoffID,
		ev.FromValue, ev.ToValue, ev.SourceFindingID)
	out, err := scanFindingEvent(row)
	if err != nil {
		return FindingEvent{}, fmt.Errorf("record finding event: %w", err)
	}
	return out, nil
}

func scanFindingEvent(row pgx.Row) (FindingEvent, error) {
	var ev FindingEvent
	err := row.Scan(&ev.ID, &ev.FindingID, &ev.EngagementID, &ev.Kind, &ev.FromStatus, &ev.ToStatus, &ev.ActorKind, &ev.Actor, &ev.Note,
		&ev.FromValue, &ev.ToValue, &ev.SignoffID, &ev.SourceFindingID, &ev.CreatedAt)
	return ev, err
}
