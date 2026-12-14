package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// GeneratedRule is a detection rule the harness generated from observed
// evidence, with the provenance and validation counts that justify it and its
// review state. See internal/detgen for how the body is produced.
type GeneratedRule struct {
	ID           int64           `json:"id"`
	EngagementID int64           `json:"engagement_id"`
	SourceKind   string          `json:"source_kind"`
	SourceID     int64           `json:"source_id"`
	Format       string          `json:"format"`
	Title        string          `json:"title"`
	Techniques   []string        `json:"techniques"`
	Body         string          `json:"body"`
	BodySHA256   string          `json:"body_sha256"`
	Provenance   json.RawMessage `json:"provenance"`
	Validation   json.RawMessage `json:"validation"`
	Status       string          `json:"status"`
	ReviewedBy   string          `json:"reviewed_by,omitempty"`
	ReviewedAt   *time.Time      `json:"reviewed_at,omitempty"`
	SignoffID    *int64          `json:"signoff_id,omitempty"`
	CreatedAt    time.Time       `json:"created_at"`
}

// Generated-rule statuses and source kinds.
const (
	GeneratedStatusCandidate = "candidate"
	GeneratedStatusApproved  = "approved"
	GeneratedStatusRejected  = "rejected"

	GeneratedSourceObservation = "observation"
	GeneratedSourceFinding     = "finding"
)

// ErrNotCandidate is returned by Review when the rule is not an open candidate
// (it was already approved or rejected), so a review is idempotent and races
// are visible rather than silently overwriting a decision.
var ErrNotCandidate = errors.New("generated rule is not an open candidate")

var errGeneratedNoStore = errors.New("generated rules store: postgres not configured")

// GeneratedRules stores and reviews generated detection rules.
type GeneratedRules struct {
	pool *Pool
}

// NewGeneratedRules returns a store over the pool, or nil if it is nil.
func NewGeneratedRules(pool *Pool) *GeneratedRules {
	if pool == nil {
		return nil
	}
	return &GeneratedRules{pool: pool}
}

// RecordGeneratedInput is one generated rule to store. Status is candidate for
// a validated rule or rejected for one that could not be validated.
type RecordGeneratedInput struct {
	EngagementID int64
	SourceKind   string
	SourceID     int64
	Format       string
	Title        string
	Techniques   []string
	Body         string
	BodySHA256   string
	Provenance   json.RawMessage
	Validation   json.RawMessage
	Status       string
}

// Record inserts a generated rule and returns its id.
func (s *GeneratedRules) Record(ctx context.Context, in RecordGeneratedInput) (int64, error) {
	if s == nil || s.pool == nil {
		return 0, errGeneratedNoStore
	}
	var id int64
	err := s.pool.QueryRow(ctx, `
		INSERT INTO harness.generated_rules
			(engagement_id, source_kind, source_id, format, title, techniques,
			 body, body_sha256, provenance, validation, status)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
		RETURNING id`,
		in.EngagementID, in.SourceKind, in.SourceID, in.Format, in.Title,
		nonNilSlice(in.Techniques), in.Body, in.BodySHA256,
		jsonbOrEmpty(in.Provenance), jsonbOrEmpty(in.Validation), in.Status,
	).Scan(&id)
	if err != nil {
		return 0, fmt.Errorf("record generated rule: %w", err)
	}
	return id, nil
}

// GeneratedRuleFilter narrows a list by engagement and, optionally, status.
type GeneratedRuleFilter struct {
	EngagementID int64
	Status       string
}

// List returns generated rules for an engagement, newest first.
func (s *GeneratedRules) List(ctx context.Context, f GeneratedRuleFilter) ([]GeneratedRule, error) {
	if s == nil || s.pool == nil {
		return nil, errGeneratedNoStore
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, engagement_id, source_kind, source_id, format, title, techniques,
		       body, body_sha256, provenance, validation, status, reviewed_by,
		       reviewed_at, signoff_id, created_at
		FROM harness.generated_rules
		WHERE engagement_id = $1 AND ($2 = '' OR status = $2)
		ORDER BY created_at DESC, id DESC`,
		f.EngagementID, f.Status)
	if err != nil {
		return nil, fmt.Errorf("list generated rules: %w", err)
	}
	defer rows.Close()
	var out []GeneratedRule
	for rows.Next() {
		var g GeneratedRule
		var prov, val []byte
		if err := rows.Scan(&g.ID, &g.EngagementID, &g.SourceKind, &g.SourceID, &g.Format,
			&g.Title, &g.Techniques, &g.Body, &g.BodySHA256, &prov, &val, &g.Status,
			&g.ReviewedBy, &g.ReviewedAt, &g.SignoffID, &g.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan generated rule: %w", err)
		}
		g.Provenance = json.RawMessage(prov)
		g.Validation = json.RawMessage(val)
		out = append(out, g)
	}
	return out, rows.Err()
}

// ReviewInput is an operator decision on a candidate.
type ReviewInput struct {
	ID         int64
	Approve    bool
	ReviewedBy string
	SignoffID  *int64
}

// Review moves an open candidate to approved or rejected. It is an operator
// action: an agent cannot reach it. Returns ErrNotCandidate if the rule was
// already decided, so a second review does not overwrite the first.
func (s *GeneratedRules) Review(ctx context.Context, in ReviewInput) (GeneratedRule, error) {
	if s == nil || s.pool == nil {
		return GeneratedRule{}, errGeneratedNoStore
	}
	status := GeneratedStatusRejected
	if in.Approve {
		status = GeneratedStatusApproved
	}
	rows, err := s.pool.Query(ctx, `
		UPDATE harness.generated_rules
		SET status = $2, reviewed_by = $3, reviewed_at = now(), signoff_id = $4
		WHERE id = $1 AND status = 'candidate'
		RETURNING id, engagement_id, source_kind, source_id, format, title, techniques,
		          body, body_sha256, provenance, validation, status, reviewed_by,
		          reviewed_at, signoff_id, created_at`,
		in.ID, status, in.ReviewedBy, in.SignoffID)
	if err != nil {
		return GeneratedRule{}, fmt.Errorf("review generated rule: %w", err)
	}
	defer rows.Close()
	if !rows.Next() {
		return GeneratedRule{}, ErrNotCandidate
	}
	var g GeneratedRule
	var prov, val []byte
	if err := rows.Scan(&g.ID, &g.EngagementID, &g.SourceKind, &g.SourceID, &g.Format,
		&g.Title, &g.Techniques, &g.Body, &g.BodySHA256, &prov, &val, &g.Status,
		&g.ReviewedBy, &g.ReviewedAt, &g.SignoffID, &g.CreatedAt); err != nil {
		return GeneratedRule{}, fmt.Errorf("scan reviewed rule: %w", err)
	}
	g.Provenance = json.RawMessage(prov)
	g.Validation = json.RawMessage(val)
	return g, rows.Err()
}
