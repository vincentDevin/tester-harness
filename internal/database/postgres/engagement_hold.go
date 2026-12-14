package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"tester-harness/internal/events"
	"tester-harness/internal/outcome"

	"github.com/jackc/pgx/v5"
)

var (
	// ErrEngagementHeld is a hold on an engagement already on hold.
	ErrEngagementHeld = errors.New("is already on hold")
	// ErrEngagementNotHeld is a release of an engagement not on hold.
	ErrEngagementNotHeld = errors.New("is not on hold")
)

// updateOpen applies set to an open (planned or in-progress) engagement that
// matches cond, and returns it. When nothing matched it reports why: not
// found, finished, or (held reports the engagement's hold) the condition. A
// hook runs inside the transaction before it commits.
func (e *Engagements) updateOpen(ctx context.Context, id int64, set, cond string, onMismatch func(Engagement) error,
	audit func(Engagement) []events.ActivityEvent, hook finishHook, args ...any) (Engagement, error) {
	if e == nil {
		return Engagement{}, errors.New("engagements store: postgres not configured")
	}
	all := append([]any{id}, args...)
	q := fmt.Sprintf(`
		WITH updated AS (
			UPDATE harness.engagements SET %s
			WHERE id = $1 AND status IN ('planned', 'in_progress') AND %s
			RETURNING *
		)
		SELECT %s FROM updated e LEFT JOIN harness.targets t ON t.id = e.target_id`,
		set, cond, engagementSelectColumns)
	tx, err := e.pool.Begin(ctx)
	if err != nil {
		return Engagement{}, fmt.Errorf("begin engagement %d change: %w", id, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var out Engagement
	err = scanEngagement(tx.QueryRow(ctx, q, all...), &out)
	if err == nil {
		if audit != nil {
			if out.Audited, err = recordAudit(ctx, tx, audit(out)); err != nil {
				return Engagement{}, err
			}
		}
		if hook != nil {
			if err := hook(ctx, tx, out); err != nil {
				return Engagement{}, err
			}
		}
		return out, tx.Commit(ctx)
	}
	_ = tx.Rollback(ctx)
	if !errors.Is(err, pgx.ErrNoRows) {
		return Engagement{}, fmt.Errorf("update engagement %d: %w", id, err)
	}
	cur, gerr := e.Get(ctx, id)
	if gerr != nil {
		return Engagement{}, gerr
	}
	if cur.Status != EngagementPlanned && cur.Status != EngagementInProgress {
		return Engagement{}, fmt.Errorf("engagement %d %w (status %s)", id, ErrEngagementFinished, cur.Status)
	}
	return Engagement{}, onMismatch(cur)
}

// Hold puts an open engagement on hold: nothing new that reaches the target
// starts until it is released.
// audit builds the events that record it, written in the same transaction,
// as for Release and Abort.
func (e *Engagements) Hold(ctx context.Context, id int64, reason, by string, audit func(Engagement) []events.ActivityEvent) (Engagement, error) {
	return e.updateOpen(ctx, id, `held_at = now(), hold_reason = $2, held_by = $3`, `held_at IS NULL`,
		func(Engagement) error { return fmt.Errorf("engagement %d %w", id, ErrEngagementHeld) },
		audit, nil, strings.TrimSpace(reason), strings.TrimSpace(by))
}

// Release lifts the hold on an open engagement.
func (e *Engagements) Release(ctx context.Context, id int64, audit func(Engagement) []events.ActivityEvent) (Engagement, error) {
	return e.updateOpen(ctx, id, `held_at = NULL, hold_reason = '', held_by = ''`, `held_at IS NOT NULL`,
		func(Engagement) error { return fmt.Errorf("engagement %d %w", id, ErrEngagementNotHeld) }, audit, nil)
}

// Abort ends an open engagement as aborted, lifts any hold and appends who
// aborted it and why to its notes. When the store has an outcome ledger
// attached, the ledger is written in the same transaction — but behind a
// savepoint, so a ledger fault is recorded and the stop still commits: the
// stop guarantee outranks ledger atomicity. The written outcome is returned
// for the caller's outcome event; it is zero when none was written.
func (e *Engagements) Abort(ctx context.Context, id int64, reason, by string, audit func(Engagement) []events.ActivityEvent) (Engagement, outcome.Outcome, error) {
	note := "Aborted by " + strings.TrimSpace(by)
	if r := strings.TrimSpace(reason); r != "" {
		note += ": " + r
	}
	var (
		written     outcome.Outcome
		extraEvents []events.ActivityEvent
		failureNote string
		hook        finishHook
	)
	if e != nil && e.outcomes != nil {
		// The grid reads through the pool; read it before the transaction so
		// the abort never waits on a second connection.
		coverage := e.outcomes.CoverageFor(ctx, id)
		hook = func(ctx context.Context, tx pgx.Tx, finished Engagement) error {
			if _, err := tx.Exec(ctx, "SAVEPOINT outcome_ledger"); err != nil {
				return err
			}
			o, err := e.outcomes.WriteTx(ctx, tx, finished, coverage)
			if err == nil {
				if _, rerr := tx.Exec(ctx, "RELEASE SAVEPOINT outcome_ledger"); rerr != nil {
					return rerr
				}
				written = o
				return nil
			}
			// The ledger could not be written: roll back just that write, record
			// the degraded outcome so it is never silent, and still stop.
			if _, rerr := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT outcome_ledger"); rerr != nil {
				return rerr
			}
			failureNote = ledgerFailureNote(err)
			if _, nerr := tx.Exec(ctx, `UPDATE harness.engagements
				SET notes = COALESCE(NULLIF(notes, '') || E'\n\n', '') || $2
				WHERE id = $1`, finished.ID, failureNote); nerr != nil {
				return nerr
			}
			evs, aerr := recordAudit(ctx, tx, []events.ActivityEvent{{
				Type: events.TypeEngagementOutcome, Source: events.SourceSystem,
				Status: events.StatusFailed, EngagementID: finished.ID, TargetID: finished.TargetIDString(),
				Title:   "engagement outcome ledger failed to write at abort",
				Payload: map[string]any{"error": err.Error()},
			}})
			if aerr != nil {
				return aerr
			}
			extraEvents = append(extraEvents, evs...)
			return nil
		}
	}
	eng, err := e.updateOpen(ctx, id,
		`status = 'aborted', finished_at = now(), held_at = NULL, hold_reason = '', held_by = '',
		 notes = COALESCE(NULLIF(notes, '') || E'\n\n', '') || $2`,
		`TRUE`, func(Engagement) error { return fmt.Errorf("abort engagement %d: no row updated", id) }, audit, hook, note)
	if err != nil {
		return Engagement{}, outcome.Outcome{}, err
	}
	if failureNote != "" {
		// The returned struct is the pre-hook snapshot; reflect the failure note
		// the hook appended so the response matches the committed row.
		eng.Notes = appendNote(eng.Notes, failureNote)
	}
	eng.Audited = append(eng.Audited, extraEvents...)
	return eng, written, nil
}

// appendNote appends note to notes the way the abort's SQL does: on its own
// line when notes already hold text, alone when they are empty.
func appendNote(notes, note string) string {
	if notes == "" {
		return note
	}
	return notes + "\n\n" + note
}

// ledgerFailureNote is the note appended to an aborted engagement whose ledger
// could not be written: the stop happened, but the outcome is missing.
func ledgerFailureNote(err error) string {
	return "Outcome ledger could not be written at abort (the stop still happened): " + err.Error()
}
