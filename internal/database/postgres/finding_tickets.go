package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// recordTimeout bounds keeping a ticket's reference once the tracker has
// filed it.
const recordTimeout = 10 * time.Second

// FindingTickets keeps the tickets findings were filed as: at most one per
// finding per tracker.
type FindingTickets struct{ pool *Pool }

// NewFindingTickets returns the store over pool, or nil without one.
func NewFindingTickets(pool *Pool) *FindingTickets {
	if pool == nil {
		return nil
	}
	return &FindingTickets{pool: pool}
}

// FindingTicket is a finding filed with a tracker, and the tracker's
// reference to it.
type FindingTicket struct {
	FindingID  int64     `json:"finding_id"`
	Tracker    string    `json:"tracker"`
	ExternalID string    `json:"external_id"`
	URL        string    `json:"url,omitempty"`
	CreatedBy  string    `json:"created_by"`
	CreatedAt  time.Time `json:"created_at"`
}

// FileFunc files the ticket with the tracker and returns its reference.
type FileFunc func(ctx context.Context) (externalID, url string, err error)

const ticketColumns = `finding_id, tracker, external_id, url, created_by, created_at`

func scanTicket(row pgx.Row) (FindingTicket, error) {
	var t FindingTicket
	err := row.Scan(&t.FindingID, &t.Tracker, &t.ExternalID, &t.URL, &t.CreatedBy, &t.CreatedAt)
	return t, err
}

// Get returns the finding's ticket with the tracker; ErrNotFound when it has
// none.
func (s *FindingTickets) Get(ctx context.Context, findingID int64, tracker string) (FindingTicket, error) {
	if s == nil {
		return FindingTicket{}, errors.New("finding tickets store: postgres not configured")
	}
	t, err := scanTicket(s.pool.QueryRow(ctx, `SELECT `+ticketColumns+` FROM harness.finding_tickets
		WHERE finding_id = $1 AND tracker = $2`, findingID, tracker))
	if errors.Is(err, pgx.ErrNoRows) {
		return FindingTicket{}, ErrNotFound
	}
	if err != nil {
		return FindingTicket{}, fmt.Errorf("read finding ticket: %w", err)
	}
	return t, nil
}

// File files the finding with the tracker once. Under a lock on the finding
// and tracker, it returns the ticket already filed, created false, or calls
// file and keeps the reference it returns. A filing that fails keeps
// nothing; once the tracker has filed, its reference is kept even if ctx
// ends.
func (s *FindingTickets) File(ctx context.Context, findingID int64, tracker, by string, file FileFunc) (FindingTicket, bool, error) {
	if s == nil {
		return FindingTicket{}, false, errors.New("finding tickets store: postgres not configured")
	}
	tracker, by = strings.TrimSpace(tracker), strings.TrimSpace(by)
	if tracker == "" || by == "" {
		return FindingTicket{}, false, errors.New("filing a ticket needs a tracker and who files it")
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return FindingTicket{}, false, fmt.Errorf("file ticket: %w", err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`,
		fmt.Sprintf("finding_ticket:%d:%s", findingID, tracker)); err != nil {
		return FindingTicket{}, false, fmt.Errorf("take the finding's ticket lock: %w", err)
	}
	// The finding is held until the ticket is kept, so it cannot go between.
	var one int
	err = tx.QueryRow(ctx, `SELECT 1 FROM harness.vulnerabilities WHERE id = $1 FOR KEY SHARE`, findingID).Scan(&one)
	if errors.Is(err, pgx.ErrNoRows) {
		return FindingTicket{}, false, ErrNotFound
	}
	if err != nil {
		return FindingTicket{}, false, fmt.Errorf("read finding: %w", err)
	}
	filed, err := scanTicket(tx.QueryRow(ctx, `SELECT `+ticketColumns+` FROM harness.finding_tickets
		WHERE finding_id = $1 AND tracker = $2`, findingID, tracker))
	switch {
	case err == nil:
		return filed, false, nil
	case !errors.Is(err, pgx.ErrNoRows):
		return FindingTicket{}, false, fmt.Errorf("read finding ticket: %w", err)
	}

	id, url, err := file(ctx)
	if err != nil {
		return FindingTicket{}, false, err
	}
	keep, cancel := context.WithTimeout(context.WithoutCancel(ctx), recordTimeout)
	defer cancel()
	t, err := scanTicket(tx.QueryRow(keep, `INSERT INTO harness.finding_tickets (finding_id, tracker, external_id, url, created_by)
		VALUES ($1, $2, $3, $4, $5) RETURNING `+ticketColumns, findingID, tracker, id, url, by))
	if err == nil {
		err = tx.Commit(keep)
	}
	if err != nil {
		return FindingTicket{}, false, fmt.Errorf("%s filed the finding as %q, but the reference was not kept: %w", tracker, id, err)
	}
	return t, true, nil
}

// ForFinding returns the finding's tickets, oldest first.
func (s *FindingTickets) ForFinding(ctx context.Context, findingID int64) ([]FindingTicket, error) {
	if s == nil {
		return nil, errors.New("finding tickets store: postgres not configured")
	}
	return collect(ctx, s.pool, "read finding tickets", scanTicket, `SELECT `+ticketColumns+` FROM harness.finding_tickets
		WHERE finding_id = $1 ORDER BY created_at, tracker`, findingID)
}
