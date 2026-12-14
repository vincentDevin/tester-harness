package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"tester-harness/internal/events"
	"time"

	"github.com/jackc/pgx/v5"
)

// Checkpoint kinds and statuses.
const (
	CheckpointQuestion = "question"
	CheckpointKind     = "checkpoint"

	CheckpointOpen      = "open"
	CheckpointAnswered  = "answered"
	CheckpointWithdrawn = "withdrawn"
)

// Size limits on what an agent may put in front of the operator.
const (
	MaxCheckpointText    = 8 << 10
	MaxCheckpointContext = 64 << 10
	MaxCheckpointOptions = 10
)

// ErrCheckpointClosed is an act on a checkpoint that is no longer open.
var ErrCheckpointClosed = errors.New("checkpoint is no longer open")

// Checkpoint is an agent's question or checkpoint to the operator.
type Checkpoint struct {
	ID           int64          `json:"id"`
	EngagementID int64          `json:"engagement_id"`
	ConnID       string         `json:"conn_id,omitempty"`
	Kind         string         `json:"kind"`
	Blocking     bool           `json:"blocking"`
	Title        string         `json:"title"`
	Question     string         `json:"question"`
	Context      map[string]any `json:"context,omitempty"`
	Options      []string       `json:"options,omitempty"`
	Status       string         `json:"status"`
	Answer       string         `json:"answer,omitempty"`
	AnswerChoice string         `json:"answer_choice,omitempty"`
	AnsweredBy   string         `json:"answered_by,omitempty"`
	SignoffID    *int64         `json:"signoff_id,omitempty"`
	CreatedAt    time.Time      `json:"created_at"`
	AnsweredAt   *time.Time     `json:"answered_at,omitempty"`

	// Audited are the events written with an answer, for the bus.
	Audited []events.ActivityEvent `json:"-"`
}

// Checkpoints stores operator checkpoints.
type Checkpoints struct{ pool *Pool }

// NewCheckpoints returns the store, or nil without a pool.
func NewCheckpoints(pool *Pool) *Checkpoints {
	if pool == nil {
		return nil
	}
	return &Checkpoints{pool: pool}
}

var errCheckpointsUnconfigured = errors.New("checkpoints store: postgres not configured")

const checkpointColumns = `id, engagement_id, conn_id, kind, blocking, title, question, context, options, status,
	answer, answer_choice, answered_by, signoff_id, created_at, answered_at`

func scanCheckpoint(row pgx.Row) (Checkpoint, error) {
	var (
		c          Checkpoint
		ctxRaw, op []byte
	)
	if err := row.Scan(&c.ID, &c.EngagementID, &c.ConnID, &c.Kind, &c.Blocking, &c.Title, &c.Question, &ctxRaw, &op,
		&c.Status, &c.Answer, &c.AnswerChoice, &c.AnsweredBy, &c.SignoffID, &c.CreatedAt, &c.AnsweredAt); err != nil {
		return Checkpoint{}, err
	}
	if err := json.Unmarshal(ctxRaw, &c.Context); err != nil {
		return Checkpoint{}, fmt.Errorf("checkpoint %d context: %w", c.ID, err)
	}
	if err := json.Unmarshal(op, &c.Options); err != nil {
		return Checkpoint{}, fmt.Errorf("checkpoint %d options: %w", c.ID, err)
	}
	return c, nil
}

// OpenCheckpointInput is a checkpoint as the agent raises it, already masked.
type OpenCheckpointInput struct {
	EngagementID int64
	ConnID       string
	// APIKeyID is the client key behind the session that asked.
	APIKeyID string
	Blocking bool
	Title    string
	Question string
	Context  map[string]any
	Options  []string
}

// Open records a checkpoint. One with a context (the agent's snapshot of
// where it is) is a checkpoint; one without is a question.
func (s *Checkpoints) Open(ctx context.Context, in OpenCheckpointInput) (Checkpoint, error) {
	if s == nil {
		return Checkpoint{}, errCheckpointsUnconfigured
	}
	in.Title, in.Question = strings.TrimSpace(in.Title), strings.TrimSpace(in.Question)
	switch {
	case in.Title == "" || in.Question == "":
		return Checkpoint{}, errors.New("a checkpoint needs a title and a question")
	case len(in.Title)+len(in.Question) > MaxCheckpointText:
		return Checkpoint{}, fmt.Errorf("the title and question are over %d bytes", MaxCheckpointText)
	case len(in.Options) > MaxCheckpointOptions:
		return Checkpoint{}, fmt.Errorf("at most %d options", MaxCheckpointOptions)
	}
	kind, snapshot := CheckpointQuestion, in.Context
	if len(snapshot) > 0 {
		kind = CheckpointKind
	} else {
		snapshot = map[string]any{}
	}
	ctxJSON, err := json.Marshal(snapshot)
	if err != nil {
		return Checkpoint{}, fmt.Errorf("checkpoint context: %w", err)
	}
	if len(ctxJSON) > MaxCheckpointContext {
		return Checkpoint{}, fmt.Errorf("the context is over %d bytes; summarise it", MaxCheckpointContext)
	}
	options := in.Options
	if options == nil {
		options = []string{}
	}
	opJSON, _ := json.Marshal(options)
	c, err := scanCheckpoint(s.pool.QueryRow(ctx, `INSERT INTO harness.operator_checkpoints
		(engagement_id, conn_id, kind, blocking, title, question, context, options, api_key_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULLIF($9, '')) RETURNING `+checkpointColumns,
		in.EngagementID, in.ConnID, kind, in.Blocking, in.Title, in.Question, ctxJSON, opJSON, in.APIKeyID))
	if err != nil {
		return Checkpoint{}, fmt.Errorf("open checkpoint: %w", err)
	}
	return c, nil
}

// Get returns one checkpoint.
func (s *Checkpoints) Get(ctx context.Context, id int64) (Checkpoint, error) {
	if s == nil {
		return Checkpoint{}, errCheckpointsUnconfigured
	}
	c, err := scanCheckpoint(s.pool.QueryRow(ctx, `SELECT `+checkpointColumns+` FROM harness.operator_checkpoints WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return Checkpoint{}, fmt.Errorf("checkpoint %d %w", id, ErrNotFound)
	}
	if err != nil {
		return Checkpoint{}, fmt.Errorf("get checkpoint %d: %w", id, err)
	}
	return c, nil
}

// List returns checkpoints, newest first; a zero engagement or empty status
// matches all.
func (s *Checkpoints) List(ctx context.Context, engagementID int64, status string, limit int) ([]Checkpoint, error) {
	if s == nil {
		return nil, errCheckpointsUnconfigured
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	return collect(ctx, s.pool, "list checkpoints", scanCheckpoint, `SELECT `+checkpointColumns+` FROM harness.operator_checkpoints
		WHERE ($1 = 0 OR engagement_id = $1) AND ($2 = '' OR status = $2) ORDER BY id DESC LIMIT $3`, engagementID, status, limit)
}

// Withdraw closes an open checkpoint of the engagement unanswered.
func (s *Checkpoints) Withdraw(ctx context.Context, id, engagementID int64) (Checkpoint, error) {
	if s == nil {
		return Checkpoint{}, errCheckpointsUnconfigured
	}
	c, err := scanCheckpoint(s.pool.QueryRow(ctx, `UPDATE harness.operator_checkpoints SET status = $3, answered_at = now()
		WHERE id = $1 AND engagement_id = $2 AND status = $4 RETURNING `+checkpointColumns,
		id, engagementID, CheckpointWithdrawn, CheckpointOpen))
	if errors.Is(err, pgx.ErrNoRows) {
		cur, gerr := s.Get(ctx, id)
		if gerr != nil && !errors.Is(gerr, ErrNotFound) {
			return Checkpoint{}, gerr
		}
		if gerr == nil && cur.EngagementID == engagementID {
			return cur, fmt.Errorf("checkpoint %d is %s: %w", id, cur.Status, ErrCheckpointClosed)
		}
		return Checkpoint{}, fmt.Errorf("checkpoint %d %w", id, ErrNotFound)
	}
	if err != nil {
		return Checkpoint{}, fmt.Errorf("withdraw checkpoint %d: %w", id, err)
	}
	return c, nil
}

// ErrInvalidAnswer is an answer the checkpoint cannot take.
var ErrInvalidAnswer = errors.New("invalid answer")

// AnswerCheckpointInput is the operator's answer: free text, a choice from
// the checkpoint's options, or both.
type AnswerCheckpointInput struct {
	ID         int64
	Answer     string
	Choice     string
	AnsweredBy string
	// SignoffID is the operator signature over the answer, when signed.
	SignoffID *int64
	// Audit builds the events that record the answer, written in its
	// transaction: the answer is not given if they cannot be.
	Audit func(Checkpoint) []events.ActivityEvent
}

// Answer answers an open checkpoint, once.
func (s *Checkpoints) Answer(ctx context.Context, in AnswerCheckpointInput) (Checkpoint, error) {
	if s == nil {
		return Checkpoint{}, errCheckpointsUnconfigured
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Checkpoint{}, fmt.Errorf("begin answer: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	c, err := s.answer(ctx, tx, in)
	if err != nil {
		return Checkpoint{}, err
	}
	return c, tx.Commit(ctx)
}

func (s *Checkpoints) answer(ctx context.Context, q pgx.Tx, in AnswerCheckpointInput) (Checkpoint, error) {
	in.Answer, in.Choice, in.AnsweredBy = strings.TrimSpace(in.Answer), strings.TrimSpace(in.Choice), strings.TrimSpace(in.AnsweredBy)
	switch {
	case in.AnsweredBy == "":
		return Checkpoint{}, fmt.Errorf("%w: answered_by is required", ErrInvalidAnswer)
	case in.Answer == "" && in.Choice == "":
		return Checkpoint{}, fmt.Errorf("%w: an answer or a choice is required", ErrInvalidAnswer)
	case len(in.Answer) > MaxCheckpointText:
		return Checkpoint{}, fmt.Errorf("%w: the answer is over %d bytes", ErrInvalidAnswer, MaxCheckpointText)
	}
	cur, err := scanCheckpoint(q.QueryRow(ctx, `SELECT `+checkpointColumns+` FROM harness.operator_checkpoints WHERE id = $1`, in.ID))
	if errors.Is(err, pgx.ErrNoRows) {
		return Checkpoint{}, fmt.Errorf("checkpoint %d %w", in.ID, ErrNotFound)
	}
	if err != nil {
		return Checkpoint{}, fmt.Errorf("get checkpoint %d: %w", in.ID, err)
	}
	if in.Choice != "" && !slices.Contains(cur.Options, in.Choice) {
		return Checkpoint{}, fmt.Errorf("%w: %q is not one of the checkpoint's options", ErrInvalidAnswer, in.Choice)
	}
	c, err := scanCheckpoint(q.QueryRow(ctx, `UPDATE harness.operator_checkpoints
		SET status = $2, answer = $3, answer_choice = $4, answered_by = $5, signoff_id = $6, answered_at = now()
		WHERE id = $1 AND status = $7 RETURNING `+checkpointColumns,
		in.ID, CheckpointAnswered, in.Answer, in.Choice, in.AnsweredBy, in.SignoffID, CheckpointOpen))
	if errors.Is(err, pgx.ErrNoRows) {
		return Checkpoint{}, fmt.Errorf("checkpoint %d is %s: %w", in.ID, cur.Status, ErrCheckpointClosed)
	}
	if err != nil {
		return Checkpoint{}, fmt.Errorf("answer checkpoint %d: %w", in.ID, err)
	}
	if in.Audit != nil {
		if c.Audited, err = recordAudit(ctx, q, in.Audit(c)); err != nil {
			return Checkpoint{}, err
		}
	}
	return c, nil
}
