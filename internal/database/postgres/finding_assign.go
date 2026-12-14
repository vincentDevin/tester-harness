package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"tester-harness/internal/findings"
)

// maxOwnerLen bounds a finding's owner, a free-text name.
const maxOwnerLen = 200

// ErrSignatureRequired is returned for an unsigned move that must be signed.
var ErrSignatureRequired = errors.New("must be signed")

// FindingChange is an operator's change to a finding: a new status, who
// fixes it, by when, or any of them at once. A nil Owner or DueDate is left
// as it is; an empty one clears it.
type FindingChange struct {
	Status string
	Owner  *string
	// DueDate is a date, YYYY-MM-DD.
	DueDate  *string
	By, Note string
	// SignatureRequired refuses a move that must be signed: setting a
	// finding aside, or reopening one.
	SignatureRequired bool
}

// ChangeFinding applies an operator's change in one transaction: the status
// move first, under the triage model, then the owner and the due date. Each
// change goes on the finding's history; setting a value to what it already
// is records nothing.
func (e *Engagements) ChangeFinding(ctx context.Context, findingID int64, c FindingChange) ([]FindingEvent, error) {
	if e == nil {
		return nil, errors.New("engagements store: postgres not configured")
	}
	if err := c.normalize(); err != nil {
		return nil, err
	}
	tx, err := e.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("change finding %d: begin: %w", findingID, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	engID, status, fixVerified, err := lockFinding(ctx, tx, findingID, 0)
	if err != nil {
		return nil, err
	}
	if c.Status != "" && c.SignatureRequired && findings.NeedsSignature(status, c.Status) {
		return nil, fmt.Errorf("moving finding %d from %s to %s %w", findingID, status, c.Status, ErrSignatureRequired)
	}
	out := []FindingEvent{}
	if c.Status != "" {
		ev, err := triageTx(ctx, tx, findingID, engID, status, fixVerified,
			TriageInput{To: c.Status, ActorKind: findings.ActorOperator, Actor: c.By, Note: c.Note}, nil)
		if err != nil {
			return nil, err
		}
		out, status = append(out, ev), c.Status
	}
	assigned, err := assignTx(ctx, tx, findingID, engID, status, c)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("change finding %d: commit: %w", findingID, err)
	}
	return append(out, assigned...), nil
}

func (c *FindingChange) normalize() error {
	c.Status, c.By = strings.TrimSpace(c.Status), strings.TrimSpace(c.By)
	switch {
	case c.By == "":
		return errors.New("a finding change needs who made it")
	case c.Status == "" && c.Owner == nil && c.DueDate == nil:
		return errors.New("nothing to change: set a status, an owner or a due date")
	}
	if c.Owner != nil {
		o := strings.TrimSpace(*c.Owner)
		if utf8.RuneCountInString(o) > maxOwnerLen {
			return fmt.Errorf("owner is longer than %d characters", maxOwnerLen)
		}
		c.Owner = &o
	}
	if c.DueDate != nil {
		d := strings.TrimSpace(*c.DueDate)
		if _, err := time.Parse(time.DateOnly, d); d != "" && err != nil {
			return fmt.Errorf("due date %q is not a date (YYYY-MM-DD)", d)
		}
		c.DueDate = &d
	}
	return nil
}

// assignTx sets a held finding's owner and due date, recording each one that
// changes. status is the finding's status, after any move in the same change.
func assignTx(ctx context.Context, tx pgx.Tx, findingID, engID int64, status string, c FindingChange) ([]FindingEvent, error) {
	if c.Owner == nil && c.DueDate == nil {
		return nil, nil
	}
	var owner, due string
	if err := tx.QueryRow(ctx, `SELECT COALESCE(owner, ''), COALESCE(to_char(due_date, 'YYYY-MM-DD'), '')
		FROM harness.vulnerabilities WHERE id = $1`, findingID).Scan(&owner, &due); err != nil {
		return nil, fmt.Errorf("assign finding %d: %w", findingID, err)
	}
	changes := []struct {
		kind, set string
		from, to  *string
	}{
		{FindingEventOwnerChanged, "owner = NULLIF($2, '')", &owner, c.Owner},
		{FindingEventDueChanged, "due_date = NULLIF($2, '')::date", &due, c.DueDate},
	}
	var out []FindingEvent
	for _, ch := range changes {
		if ch.to == nil || *ch.to == *ch.from {
			continue
		}
		if _, err := tx.Exec(ctx, `UPDATE harness.vulnerabilities SET `+ch.set+`, updated_at = now() WHERE id = $1`,
			findingID, *ch.to); err != nil {
			return nil, fmt.Errorf("assign finding %d: %w", findingID, err)
		}
		ev, err := insertFindingEvent(ctx, tx, FindingEvent{FindingID: findingID, EngagementID: engID, Kind: ch.kind,
			FromStatus: status, ToStatus: status, ActorKind: findings.ActorOperator, Actor: c.By, Note: c.Note,
			FromValue: *ch.from, ToValue: *ch.to})
		if err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	return out, nil
}
