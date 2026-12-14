package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

var errUnconfiguredSignoffs = errors.New("signoffs store: postgres not configured")

// Signoffs stores signed operator statements: the exact canonical bytes that
// were signed and the DSSE envelope over them, keyed so a replay is a no-op.
type Signoffs struct {
	pool *Pool
}

// NewSignoffs returns a store over pool, or nil when pool is nil.
func NewSignoffs(pool *Pool) *Signoffs {
	if pool == nil {
		return nil
	}
	return &Signoffs{pool: pool}
}

// Signoff is one stored, signed statement.
type Signoff struct {
	ID              int64           `json:"id"`
	Kind            string          `json:"kind"`
	EngagementID    *int64          `json:"engagement_id,omitempty"`
	Subject         json.RawMessage `json:"subject"`
	Statement       []byte          `json:"statement"` // the exact canonical bytes that were signed
	StatementSHA256 string          `json:"statement_sha256"`
	Envelope        json.RawMessage `json:"envelope"`
	OperatorID      int64           `json:"operator_id"`
	KeyID           string          `json:"key_id"`
	ChainHead       string          `json:"chain_head,omitempty"`
	ChainRowID      *int64          `json:"chain_row_id,omitempty"`
	CreatedAt       time.Time       `json:"created_at"`
}

// SignoffInput is a sign-off to persist.
type SignoffInput struct {
	Kind            string
	EngagementID    *int64
	Subject         json.RawMessage
	Statement       []byte
	StatementSHA256 string
	Envelope        json.RawMessage
	OperatorID      int64
	KeyID           string
	ChainHead       string
	ChainRowID      *int64
}

const signoffColumns = `id, kind, engagement_id, subject, statement, statement_sha256, envelope, operator_id, key_id, COALESCE(chain_head, ''), chain_row_id, created_at`

// Insert stores a sign-off within the caller's transaction tx, so it commits
// atomically with whatever the sign-off puts in force. A replayed statement
// (same statement_sha256) is a no-op: the already-stored row is returned and no
// duplicate is written.
func (s *Signoffs) Insert(ctx context.Context, tx pgx.Tx, in SignoffInput) (Signoff, error) {
	if s == nil {
		return Signoff{}, errUnconfiguredSignoffs
	}
	if tx == nil {
		return Signoff{}, errors.New("signoffs: a transaction is required")
	}
	if strings.TrimSpace(in.Kind) == "" {
		return Signoff{}, errors.New("signoff kind is required")
	}
	if len(in.Statement) == 0 || strings.TrimSpace(in.StatementSHA256) == "" || len(in.Envelope) == 0 {
		return Signoff{}, errors.New("signoff statement, its sha256 and the envelope are required")
	}
	if in.OperatorID == 0 || strings.TrimSpace(in.KeyID) == "" {
		return Signoff{}, errors.New("signoff operator_id and key_id are required")
	}
	subject := in.Subject
	if len(subject) == 0 {
		subject = json.RawMessage(`{}`)
	}

	sf, err := scanSignoff(tx.QueryRow(ctx, `
		INSERT INTO harness.signoffs
			(kind, engagement_id, subject, statement, statement_sha256, envelope, operator_id, key_id, chain_head, chain_row_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		ON CONFLICT (statement_sha256) DO NOTHING
		RETURNING `+signoffColumns,
		in.Kind, in.EngagementID, subject, in.Statement, in.StatementSHA256, in.Envelope,
		in.OperatorID, in.KeyID, in.ChainHead, in.ChainRowID))
	if errors.Is(err, pgx.ErrNoRows) {
		// Replay: the statement is already stored. Return the existing row.
		sf, err = scanSignoff(tx.QueryRow(ctx, `SELECT `+signoffColumns+` FROM harness.signoffs WHERE statement_sha256 = $1`, in.StatementSHA256))
		if err != nil {
			return Signoff{}, fmt.Errorf("load replayed signoff: %w", err)
		}
		return sf, nil
	}
	if err != nil {
		return Signoff{}, fmt.Errorf("insert signoff: %w", err)
	}
	return sf, nil
}

// Get returns a stored sign-off by id.
func (s *Signoffs) Get(ctx context.Context, id int64) (Signoff, error) {
	if s == nil {
		return Signoff{}, errUnconfiguredSignoffs
	}
	sf, err := scanSignoff(s.pool.QueryRow(ctx, `SELECT `+signoffColumns+` FROM harness.signoffs WHERE id = $1`, id))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Signoff{}, fmt.Errorf("signoff %d %w", id, ErrNotFound)
		}
		return Signoff{}, fmt.Errorf("get signoff %d: %w", id, err)
	}
	return sf, nil
}

// ListForEngagement returns an engagement's sign-offs, newest first.
func (s *Signoffs) ListForEngagement(ctx context.Context, engagementID int64) ([]Signoff, error) {
	if s == nil {
		return nil, errUnconfiguredSignoffs
	}
	return collect(ctx, s.pool, "list signoffs", scanSignoff,
		`SELECT `+signoffColumns+` FROM harness.signoffs WHERE engagement_id = $1 ORDER BY created_at DESC, id DESC`, engagementID)
}

func scanSignoff(row pgx.Row) (Signoff, error) {
	var sf Signoff
	if err := row.Scan(
		&sf.ID, &sf.Kind, &sf.EngagementID, &sf.Subject, &sf.Statement, &sf.StatementSHA256,
		&sf.Envelope, &sf.OperatorID, &sf.KeyID, &sf.ChainHead, &sf.ChainRowID, &sf.CreatedAt,
	); err != nil {
		return Signoff{}, err
	}
	return sf, nil
}
