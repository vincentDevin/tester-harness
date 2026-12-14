package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// ErrAttemptNotInEngagement is a note on an attempt that is not the
// engagement's.
var ErrAttemptNotInEngagement = errors.New("the attempt is not one of this engagement's")

// maxAttemptNote bounds a note, in bytes.
const maxAttemptNote = 4000

// AttemptNotes keeps what the agent made of an attempt, in its own words. A
// note sits beside the attempt and never changes its recorded cause.
type AttemptNotes struct{ pool *Pool }

// NewAttemptNotes returns the store over pool, or nil without one.
func NewAttemptNotes(pool *Pool) *AttemptNotes {
	if pool == nil {
		return nil
	}
	return &AttemptNotes{pool: pool}
}

// AttemptNote is one note on an attempt.
type AttemptNote struct {
	ID        int64     `json:"id"`
	AttemptID int64     `json:"attempt_id"`
	Note      string    `json:"note"`
	AgentID   string    `json:"agent_id,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// Add records a note on one of the engagement's attempts.
func (n *AttemptNotes) Add(ctx context.Context, engagementID, attemptID int64, note, agentID string) (AttemptNote, error) {
	if n == nil {
		return AttemptNote{}, errors.New("attempt notes store: postgres not configured")
	}
	note = strings.TrimSpace(note)
	switch {
	case note == "":
		return AttemptNote{}, errors.New("a note needs text")
	case len(note) > maxAttemptNote:
		return AttemptNote{}, fmt.Errorf("a note is at most %d bytes", maxAttemptNote)
	}
	var out AttemptNote
	err := n.pool.QueryRow(ctx, `
		INSERT INTO harness.attempt_notes (attempt_id, engagement_id, note, agent_id)
		SELECT a.id, a.engagement_id, $3, $4 FROM harness.exploit_attempts a
		 WHERE a.id = $1 AND a.engagement_id = $2
		RETURNING id, attempt_id, note, agent_id, created_at`,
		attemptID, engagementID, note, agentID).Scan(&out.ID, &out.AttemptID, &out.Note, &out.AgentID, &out.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return AttemptNote{}, ErrAttemptNotInEngagement
	}
	if err != nil {
		return AttemptNote{}, fmt.Errorf("record attempt note: %w", err)
	}
	return out, nil
}

// ForAttempt returns an attempt's notes, oldest first.
func (n *AttemptNotes) ForAttempt(ctx context.Context, attemptID int64) ([]AttemptNote, error) {
	if n == nil {
		return nil, errors.New("attempt notes store: postgres not configured")
	}
	return collect(ctx, n.pool, "read attempt notes", func(r pgx.Row) (x AttemptNote, err error) {
		err = r.Scan(&x.ID, &x.AttemptID, &x.Note, &x.AgentID, &x.CreatedAt)
		return x, err
	}, `SELECT id, attempt_id, note, agent_id, created_at
		FROM harness.attempt_notes WHERE attempt_id = $1 ORDER BY created_at, id`, attemptID)
}
