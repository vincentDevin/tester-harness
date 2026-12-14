package postgres

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type ActivityEvents struct {
	pool *Pool
	// instanceKey is the public key chain checkpoints verify against.
	instanceKey ed25519.PublicKey
}

func NewActivityEvents(pool *Pool) *ActivityEvents {
	if pool == nil {
		return nil
	}
	return &ActivityEvents{pool: pool}
}

type ActivityEventInsert struct {
	EventID      string
	EventType    string
	Source       string
	ConnID       string
	EngagementID int64
	TargetID     string
	ToolName     string
	Status       string
	Title        string
	Severity     string
	DurationMS   int64
	Payload      map[string]any
	CreatedAt    time.Time
}

type ActivityEventRow struct {
	ID           string         `json:"id"`
	Type         string         `json:"type"`
	Source       string         `json:"source"`
	ConnID       string         `json:"conn_id,omitempty"`
	ToolName     string         `json:"tool_name,omitempty"`
	Status       string         `json:"status,omitempty"`
	DurationMS   int64          `json:"duration_ms,omitempty"`
	EngagementID int64          `json:"engagement_id,omitempty"`
	TargetID     string         `json:"target_id,omitempty"`
	Title        string         `json:"title,omitempty"`
	Severity     string         `json:"severity,omitempty"`
	Payload      map[string]any `json:"payload,omitempty"`
	CreatedAt    time.Time      `json:"created_at"`
}

type ActivityFilter struct {
	TargetID     string
	EngagementID int64
	Source       string
	Type         string
	ConnID       string
	Since        time.Time
	Until        time.Time

	Query  string
	Limit  int
	Offset int
}

func (f ActivityFilter) buildWhere() (where []string, args []any) {
	if f.TargetID != "" {
		if u, err := uuid.Parse(f.TargetID); err == nil {
			args = append(args, u)
			where = append(where, fmt.Sprintf("target_id = $%d", len(args)))
		} else {

			where = append(where, "false")
		}
	}
	if f.EngagementID != 0 {
		args = append(args, f.EngagementID)
		where = append(where, fmt.Sprintf("engagement_id = $%d", len(args)))
	}
	if f.Source != "" {
		args = append(args, f.Source)
		where = append(where, fmt.Sprintf("source = $%d", len(args)))
	}
	if f.Type != "" {
		args = append(args, f.Type)
		where = append(where, fmt.Sprintf("event_type = $%d", len(args)))
	}
	if f.ConnID != "" {
		args = append(args, f.ConnID)
		where = append(where, fmt.Sprintf("conn_id = $%d", len(args)))
	}
	if !f.Since.IsZero() {
		args = append(args, f.Since)
		where = append(where, fmt.Sprintf("created_at > $%d", len(args)))
	}
	if !f.Until.IsZero() {
		args = append(args, f.Until)
		where = append(where, fmt.Sprintf("created_at <= $%d", len(args)))
	}
	if f.Query != "" {
		args = append(args, f.Query)
		n := len(args)
		where = append(where, fmt.Sprintf(
			"(tool_name ILIKE '%%'||$%d||'%%' OR COALESCE(title, '') ILIKE '%%'||$%d||'%%' OR payload::text ILIKE '%%'||$%d||'%%')",
			n, n, n))
	}
	return where, args
}

const insertActivitySQL = `
	INSERT INTO harness.activity_events
		(event_id, event_type, source, conn_id, engagement_id, target_id,
		 tool_name, status, title, severity, duration_ms, payload, created_at)
	VALUES ($1, $2, $3, NULLIF($4, ''), $5, $6,
	        NULLIF($7, ''), NULLIF($8, ''), NULLIF($9, ''), NULLIF($10, ''),
	        NULLIF($11, 0), $12, $13)
`

func buildInsertArgs(in ActivityEventInsert) []any {
	payload := in.Payload
	if payload == nil {
		payload = map[string]any{}
	}
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		payloadJSON = []byte("{}")
	}

	var engID *int64
	if in.EngagementID != 0 {
		engID = &in.EngagementID
	}
	var targetID *uuid.UUID
	if in.TargetID != "" {
		if u, err := uuid.Parse(in.TargetID); err == nil {
			targetID = &u
		}
	}
	createdAt := in.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now()
	}

	return []any{
		in.EventID, in.EventType, in.Source, in.ConnID, engID, targetID,
		in.ToolName, in.Status, in.Title, in.Severity, in.DurationMS, payloadJSON, createdAt,
	}
}

// Insert adds one activity row, under the chain's ordering lock.
func (s *ActivityEvents) Insert(ctx context.Context, in ActivityEventInsert) error {
	if s == nil {
		return nil
	}
	return s.InsertBatch(ctx, []ActivityEventInsert{in})
}

// InsertBatch adds activity rows in one transaction, under the chain's
// ordering lock.
func (s *ActivityEvents) InsertBatch(ctx context.Context, ins []ActivityEventInsert) error {
	if s == nil || len(ins) == 0 {
		return nil
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin activity batch: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := insertActivityTx(ctx, tx, ins); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// insertActivityTx adds activity rows in tx, under the chain's ordering lock.
func insertActivityTx(ctx context.Context, tx pgx.Tx, ins []ActivityEventInsert) error {
	if err := lockActivityChain(ctx, tx); err != nil {
		return err
	}
	batch := &pgx.Batch{}
	for _, in := range ins {
		batch.Queue(insertActivitySQL, buildInsertArgs(in)...)
	}
	br := tx.SendBatch(ctx, batch)
	for range ins {
		if _, err := br.Exec(); err != nil {
			_ = br.Close()
			return fmt.Errorf("insert activity batch: %w", err)
		}
	}
	if err := br.Close(); err != nil {
		return fmt.Errorf("close activity batch: %w", err)
	}
	return nil
}

func (s *ActivityEvents) CountRows(ctx context.Context) (int64, error) {
	if s == nil {
		return 0, nil
	}
	var n int64
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM harness.activity_events`).Scan(&n); err != nil {
		return 0, fmt.Errorf("count activity events: %w", err)
	}
	return n, nil
}

func (s *ActivityEvents) PruneOlderThan(ctx context.Context, cutoff time.Time, chunk int, sleep time.Duration) (int64, error) {
	if s == nil {
		return 0, nil
	}
	if chunk <= 0 {
		chunk = 5000
	}
	const q = `
		DELETE FROM harness.activity_events
		WHERE id IN (
			SELECT id FROM harness.activity_events
			WHERE created_at < $1
			ORDER BY id ASC
			LIMIT $2
		)`
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		tag, err := s.pool.Exec(ctx, q, cutoff, chunk)
		if err != nil {
			return total, fmt.Errorf("prune activity by age: %w", err)
		}
		n := tag.RowsAffected()
		total += n
		if n < int64(chunk) {
			return total, nil
		}
		if sleep > 0 {
			select {
			case <-ctx.Done():
				return total, ctx.Err()
			case <-time.After(sleep):
			}
		}
	}
}

func (s *ActivityEvents) PruneToMaxRows(ctx context.Context, maxRows, chunk int, sleep time.Duration) (int64, error) {
	if s == nil || maxRows <= 0 {
		return 0, nil
	}
	total, err := s.CountRows(ctx)
	if err != nil {
		return 0, err
	}
	excess := total - int64(maxRows)
	if excess <= 0 {
		return 0, nil
	}
	if chunk <= 0 {
		chunk = 5000
	}
	const q = `
		DELETE FROM harness.activity_events
		WHERE id IN (
			SELECT id FROM harness.activity_events
			ORDER BY id ASC
			LIMIT $1
		)`
	var deleted int64
	for deleted < excess {
		if err := ctx.Err(); err != nil {
			return deleted, err
		}
		batch := int64(chunk)
		if remaining := excess - deleted; remaining < batch {
			batch = remaining
		}
		tag, err := s.pool.Exec(ctx, q, batch)
		if err != nil {
			return deleted, fmt.Errorf("prune activity to max rows: %w", err)
		}
		n := tag.RowsAffected()
		deleted += n
		if n == 0 {
			break
		}
		if sleep > 0 && deleted < excess {
			select {
			case <-ctx.Done():
				return deleted, ctx.Err()
			case <-time.After(sleep):
			}
		}
	}
	return deleted, nil
}

const activitySelectCols = `event_id, event_type, source, COALESCE(conn_id, ''), COALESCE(tool_name, ''), COALESCE(status, ''),
	       COALESCE(duration_ms, 0), engagement_id, target_id,
	       COALESCE(title, ''), COALESCE(severity, ''), payload, created_at`

func scanActivityRow(row pgx.Row) (ActivityEventRow, error) {
	var (
		r           ActivityEventRow
		eventID     *string
		engID       *int64
		targetID    *uuid.UUID
		payloadJSON []byte
	)
	if err := row.Scan(
		&eventID, &r.Type, &r.Source, &r.ConnID, &r.ToolName, &r.Status,
		&r.DurationMS, &engID, &targetID,
		&r.Title, &r.Severity, &payloadJSON, &r.CreatedAt,
	); err != nil {
		return r, fmt.Errorf("scan activity event: %w", err)
	}
	if eventID != nil {
		r.ID = *eventID
	}
	if engID != nil {
		r.EngagementID = *engID
	}
	if targetID != nil {
		r.TargetID = targetID.String()
	}
	if len(payloadJSON) > 0 {
		_ = json.Unmarshal(payloadJSON, &r.Payload)
	}
	return r, nil
}

func (s *ActivityEvents) List(ctx context.Context, f ActivityFilter) ([]ActivityEventRow, error) {
	if s == nil {
		return nil, fmt.Errorf("activity events store: postgres not configured")
	}

	limit := f.Limit
	if limit <= 0 {
		limit = 200
	}
	if limit > 1000 {
		limit = 1000
	}

	where, args := f.buildWhere()
	whereSQL := ""
	if len(where) > 0 {
		whereSQL = " WHERE " + strings.Join(where, " AND ")
	}

	args = append(args, limit, f.Offset)
	q := `SELECT ` + activitySelectCols + `
		FROM harness.activity_events` + whereSQL +
		fmt.Sprintf(" ORDER BY created_at DESC, id DESC LIMIT $%d OFFSET $%d", len(args)-1, len(args))

	return collect(ctx, s.pool, "list activity events", scanActivityRow, q, args...)
}

func (s *ActivityEvents) Stream(ctx context.Context, f ActivityFilter, fn func(ActivityEventRow) error) error {
	if s == nil {
		return fmt.Errorf("activity events store: postgres not configured")
	}

	where, args := f.buildWhere()
	whereSQL := ""
	if len(where) > 0 {
		whereSQL = " WHERE " + strings.Join(where, " AND ")
	}
	q := `SELECT ` + activitySelectCols + `
		FROM harness.activity_events` + whereSQL +
		" ORDER BY created_at DESC, id DESC"

	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return fmt.Errorf("stream activity events: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		r, err := scanActivityRow(rows)
		if err != nil {
			return err
		}
		if err := fn(r); err != nil {
			return err
		}
	}
	return rows.Err()
}

// ToolCallCounts returns, per in-progress engagement, how many distinct tool
// calls the activity log recorded, excluding the named tools (control-plane
// tools that bypass the governor). A call emits a start and an end event under
// one event id, so ids are counted once. One aggregate query.
func (s *ActivityEvents) ToolCallCounts(ctx context.Context, exclude []string) (map[int64]int, error) {
	if s == nil {
		return nil, errors.New("activity store: postgres not configured")
	}
	if exclude == nil {
		exclude = []string{}
	}
	const q = `
		SELECT a.engagement_id, COUNT(DISTINCT COALESCE(a.event_id, a.id::text))
		FROM harness.activity_events a
		JOIN harness.engagements e ON e.id = a.engagement_id
		WHERE a.event_type = 'tool_call'
		  AND e.status = 'in_progress'
		  AND NOT (COALESCE(a.tool_name, '') = ANY($1))
		GROUP BY a.engagement_id
	`
	rows, err := s.pool.Query(ctx, q, exclude)
	if err != nil {
		return nil, fmt.Errorf("count tool calls: %w", err)
	}
	defer rows.Close()
	out := map[int64]int{}
	for rows.Next() {
		var id int64
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return nil, fmt.Errorf("scan tool call count: %w", err)
		}
		out[id] = n
	}
	return out, rows.Err()
}
