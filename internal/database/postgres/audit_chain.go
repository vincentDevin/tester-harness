package postgres

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"math"

	"github.com/jackc/pgx/v5"

	"tester-harness/internal/auditchain"
)

// activityChainLock is the advisory lock every transaction that adds activity
// rows takes before it takes an id, as does the sealer. Ids are then taken and
// committed in one order, the order the chain is sealed and verified in: a
// row can never commit below one already sealed.
const activityChainLock int64 = 0x6163746976697479

// lockActivityChain takes the chain's ordering lock for the rest of tx.
func lockActivityChain(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, activityChainLock); err != nil {
		return fmt.Errorf("take the activity chain lock: %w", err)
	}
	return nil
}

// chainedRow is an activity row with what sealing recorded on it.
type chainedRow struct {
	auditchain.Row
	PrevHash, Hash, Leaf string
	Version              int
}

func (r chainedRow) entry() auditchain.Entry {
	row := r.Row
	return auditchain.Entry{Version: r.Version, RowID: r.ID, Row: &row, Leaf: r.Leaf, PrevHash: r.PrevHash, Hash: r.Hash}
}

const chainSelectColumns = `
	id, COALESCE(event_id, ''), event_type, source, COALESCE(conn_id, ''),
	COALESCE(engagement_id, 0), COALESCE(target_id::text, ''), COALESCE(tool_name, ''),
	COALESCE(status, ''), COALESCE(title, ''), COALESCE(severity, ''),
	COALESCE(duration_ms, 0), payload::text, created_at,
	COALESCE(prev_hash, ''), COALESCE(hash, ''), COALESCE(leaf_hash, ''), COALESCE(chain_version, 1)`

func scanChainedRow(row pgx.Row) (chainedRow, error) {
	var r chainedRow
	err := row.Scan(
		&r.ID, &r.EventID, &r.EventType, &r.Source, &r.ConnID, &r.EngagementID,
		&r.TargetID, &r.ToolName, &r.Status, &r.Title, &r.Severity, &r.DurationMS,
		&r.Payload, &r.CreatedAt, &r.PrevHash, &r.Hash, &r.Leaf, &r.Version,
	)
	return r, err
}

// SealChain seals up to limit unsealed rows (all, for limit <= 0) in id order
// with chain format 2, under the ordering lock, and returns how many it
// sealed.
func (s *ActivityEvents) SealChain(ctx context.Context, limit int) (int, error) {
	if s == nil {
		return 0, nil
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("seal chain: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lockActivityChain(ctx, tx); err != nil {
		return 0, fmt.Errorf("seal chain: %w", err)
	}
	prev, err := chainHead(ctx, tx)
	if err != nil {
		return 0, err
	}

	q := `SELECT ` + chainSelectColumns + `
		FROM harness.activity_events WHERE hash IS NULL ORDER BY id ASC`
	var args []any
	if limit > 0 {
		args = append(args, limit)
		q += " LIMIT $1"
	}
	pending, err := collect(ctx, tx, "seal chain: select unsealed", scanChainedRow, q, args...)
	if err != nil {
		return 0, err
	}

	for _, r := range pending {
		leaf := auditchain.Leaf(r.Row)
		link := auditchain.Link(prev, leaf)
		tag, err := tx.Exec(ctx, `UPDATE harness.activity_events
			SET prev_hash = NULLIF($2, ''), hash = $3, leaf_hash = $4, chain_version = $5
			WHERE id = $1 AND hash IS NULL`, r.ID, prev, link, leaf, auditchain.V2)
		if err != nil {
			return 0, fmt.Errorf("seal chain: update %d: %w", r.ID, err)
		}
		if tag.RowsAffected() != 1 {
			return 0, fmt.Errorf("seal chain: row %d was sealed by another sealer", r.ID)
		}
		prev = link
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("seal chain: commit: %w", err)
	}
	return len(pending), nil
}

func chainHead(ctx context.Context, q rowQuerier) (string, error) {
	var head string
	err := q.QueryRow(ctx,
		`SELECT COALESCE(hash, '') FROM harness.activity_events
		 WHERE hash IS NOT NULL ORDER BY id DESC LIMIT 1`).Scan(&head)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("seal chain: read head: %w", err)
	}
	return head, nil
}

// ChainAnchor is a position in the sealed audit chain. The zero value means
// nothing is sealed yet.
type ChainAnchor struct {
	RowID int64
	Hash  string
}

// rowQuerier is a pool or a transaction.
type rowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// newestChainAnchor returns the newest sealed row: the history a statement
// signed now comes after.
func newestChainAnchor(ctx context.Context, q rowQuerier) (ChainAnchor, error) {
	var a ChainAnchor
	err := q.QueryRow(ctx, `SELECT id, hash FROM harness.activity_events
		WHERE hash IS NOT NULL ORDER BY id DESC LIMIT 1`).Scan(&a.RowID, &a.Hash)
	if errors.Is(err, pgx.ErrNoRows) {
		return ChainAnchor{}, nil
	}
	if err != nil {
		return ChainAnchor{}, fmt.Errorf("read chain anchor: %w", err)
	}
	return a, nil
}

// sealedRowHash returns the stored hash of sealed row id, or ErrNotFound when
// the row does not exist or is not sealed yet.
func sealedRowHash(ctx context.Context, q rowQuerier, id int64) (string, error) {
	var hash string
	err := q.QueryRow(ctx, `SELECT hash FROM harness.activity_events
		WHERE id = $1 AND hash IS NOT NULL`, id).Scan(&hash)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", fmt.Errorf("sealed audit row %d %w", id, ErrNotFound)
	}
	if err != nil {
		return "", fmt.Errorf("read sealed audit row %d: %w", id, err)
	}
	return hash, nil
}

type ChainBreak struct {
	RowID  int64  `json:"row_id"`
	Reason string `json:"reason"`

	Expected string `json:"expected,omitempty"`
	Actual   string `json:"actual,omitempty"`
}

type ChainVerification struct {
	Intact bool `json:"intact"`

	Checked int64 `json:"checked"`

	Unsealed int64 `json:"unsealed"`

	FirstID int64 `json:"first_row_id"`
	LastID  int64 `json:"last_row_id"`

	HeadHash string      `json:"head_hash,omitempty"`
	Break    *ChainBreak `json:"break,omitempty"`

	PrefixTruncated bool `json:"prefix_truncated"`

	// Gaps counts the audit_gap rows: where the log records that events were
	// dropped before they were written, Dropped in all.
	Gaps    int64 `json:"gaps"`
	Dropped int64 `json:"dropped"`

	// Checkpoints is what verification found of the signed checkpoints.
	Checkpoints *ChainCheckpointStatus `json:"checkpoints,omitempty"`
}

func (s *ActivityEvents) VerifyChain(ctx context.Context) (ChainVerification, error) {
	if s == nil {
		return ChainVerification{}, errors.New("activity store: postgres not configured")
	}

	var out ChainVerification
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE hash IS NULL),
		count(*) FILTER (WHERE event_type = 'audit_gap'),
		COALESCE(sum((payload->>'dropped')::bigint) FILTER (WHERE event_type = 'audit_gap'), 0)
		FROM harness.activity_events`).Scan(&out.Unsealed, &out.Gaps, &out.Dropped); err != nil {
		return ChainVerification{}, fmt.Errorf("verify chain: count unsealed rows and gaps: %w", err)
	}

	rows, err := s.pool.Query(ctx,
		`SELECT `+chainSelectColumns+`
		 FROM harness.activity_events WHERE hash IS NOT NULL ORDER BY id ASC`)
	if err != nil {
		return ChainVerification{}, fmt.Errorf("verify chain: select: %w", err)
	}
	defer rows.Close()
	var scanErr error
	entries := iter.Seq[auditchain.Entry](func(yield func(auditchain.Entry) bool) {
		for rows.Next() {
			r, err := scanChainedRow(rows)
			if err != nil {
				scanErr = err
				return
			}
			if !yield(r.entry()) {
				return
			}
		}
	})
	res := auditchain.Verify(entries)
	if scanErr != nil {
		return ChainVerification{}, fmt.Errorf("verify chain: scan: %w", scanErr)
	}
	if err := rows.Err(); err != nil {
		return ChainVerification{}, fmt.Errorf("verify chain: rows: %w", err)
	}
	out.Intact, out.Checked, out.FirstID, out.LastID = res.Intact, res.Checked, res.FirstID, res.LastID
	out.HeadHash, out.PrefixTruncated = res.Head, res.PrefixTruncated
	if res.Break != nil {
		out.Break = &ChainBreak{RowID: res.Break.RowID, Reason: res.Break.Reason, Expected: res.Break.Expected, Actual: res.Break.Actual}
	}
	cp, brk, err := s.checkChainCheckpoint(ctx)
	if err != nil {
		return ChainVerification{}, err
	}
	out.Checkpoints = cp
	if brk != nil && out.Break == nil {
		out.Intact, out.Break = false, brk
	}
	return out, nil
}

// StreamChain hands fn every sealed row with an id in [fromID, toID], in
// ascending id (toID <= 0: to the newest).
func (s *ActivityEvents) StreamChain(ctx context.Context, fromID, toID int64, fn func(auditchain.Entry) error) error {
	if s == nil {
		return errors.New("activity store: postgres not configured")
	}
	if toID <= 0 {
		toID = math.MaxInt64
	}
	rows, err := s.pool.Query(ctx, `SELECT `+chainSelectColumns+` FROM harness.activity_events
		WHERE hash IS NOT NULL AND id BETWEEN $1 AND $2 ORDER BY id ASC`, fromID, toID)
	if err != nil {
		return fmt.Errorf("stream chain: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		r, err := scanChainedRow(rows)
		if err != nil {
			return fmt.Errorf("stream chain: scan: %w", err)
		}
		if err := fn(r.entry()); err != nil {
			return err
		}
	}
	return rows.Err()
}
