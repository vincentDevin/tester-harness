package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type Objective struct {
	ID           int64
	EngagementID *int64
	Title        string
	Phase        string
	Status       string
	DependsOn    []int64
	Notes        string
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

var ValidStatuses = []string{"pending", "in_progress", "blocked", "complete", "ruled_out"}

func isValidStatus(s string) bool {
	for _, v := range ValidStatuses {
		if v == s {
			return true
		}
	}
	return false
}

type Objectives struct {
	pool *Pool
}

func NewObjectives(pool *Pool) *Objectives {
	if pool == nil {
		return nil
	}
	return &Objectives{pool: pool}
}

func (o *Objectives) Add(ctx context.Context, in Objective) (Objective, error) {
	if o == nil {
		return Objective{}, errors.New("objectives store: postgres not configured")
	}
	if strings.TrimSpace(in.Title) == "" {
		return Objective{}, errors.New("title is required")
	}
	if strings.TrimSpace(in.Phase) == "" {
		return Objective{}, errors.New("phase is required")
	}
	if in.Status == "" {
		in.Status = "pending"
	}
	if !isValidStatus(in.Status) {
		return Objective{}, fmt.Errorf("invalid status %q (allowed: %s)", in.Status, strings.Join(ValidStatuses, ", "))
	}
	if in.DependsOn == nil {
		in.DependsOn = []int64{}
	}

	const q = `
		INSERT INTO harness.objectives
			(engagement_id, title, phase, status, depends_on, notes)
		VALUES ($1, $2, $3, $4, $5, $6)
		RETURNING id, engagement_id, title, phase, status, depends_on, COALESCE(notes, ''), created_at, updated_at
	`
	row := o.pool.QueryRow(ctx, q, in.EngagementID, in.Title, in.Phase, in.Status, in.DependsOn, nullString(in.Notes))
	var out Objective
	if err := row.Scan(&out.ID, &out.EngagementID, &out.Title, &out.Phase, &out.Status, &out.DependsOn, &out.Notes, &out.CreatedAt, &out.UpdatedAt); err != nil {
		return Objective{}, fmt.Errorf("insert objective: %w", err)
	}
	return out, nil
}

func (o *Objectives) Get(ctx context.Context, id int64) (Objective, error) {
	if o == nil {
		return Objective{}, errors.New("objectives store: postgres not configured")
	}
	const q = `
		SELECT id, engagement_id, title, phase, status, depends_on, COALESCE(notes, ''), created_at, updated_at
		FROM harness.objectives
		WHERE id = $1
	`
	var out Objective
	err := o.pool.QueryRow(ctx, q, id).Scan(&out.ID, &out.EngagementID, &out.Title, &out.Phase, &out.Status, &out.DependsOn, &out.Notes, &out.CreatedAt, &out.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Objective{}, fmt.Errorf("objective %d %w", id, ErrNotFound)
	}
	if err != nil {
		return Objective{}, fmt.Errorf("get objective %d: %w", id, err)
	}
	return out, nil
}

type ListFilter struct {
	Phase        string
	Status       string
	EngagementID *int64
}

func (o *Objectives) List(ctx context.Context, filter ListFilter) ([]Objective, error) {
	if o == nil {
		return nil, errors.New("objectives store: postgres not configured")
	}
	args := make([]any, 0, 3)
	clauses := []string{"1=1"}

	if filter.Phase != "" {
		args = append(args, filter.Phase)
		clauses = append(clauses, fmt.Sprintf("phase = $%d", len(args)))
	}
	if filter.Status != "" {
		args = append(args, filter.Status)
		clauses = append(clauses, fmt.Sprintf("status = $%d", len(args)))
	}
	if filter.EngagementID != nil {
		args = append(args, *filter.EngagementID)
		clauses = append(clauses, fmt.Sprintf("engagement_id = $%d", len(args)))
	}

	q := `
		SELECT id, engagement_id, title, phase, status, depends_on, COALESCE(notes, ''), created_at, updated_at
		FROM harness.objectives
		WHERE ` + strings.Join(clauses, " AND ") + `
		ORDER BY id ASC
	`
	return collect(ctx, o.pool, "list objectives", func(r pgx.Row) (ob Objective, err error) {
		err = r.Scan(&ob.ID, &ob.EngagementID, &ob.Title, &ob.Phase, &ob.Status, &ob.DependsOn, &ob.Notes, &ob.CreatedAt, &ob.UpdatedAt)
		return ob, err
	}, q, args...)
}

func (o *Objectives) Update(ctx context.Context, id int64, status string, notes *string) (Objective, error) {
	if o == nil {
		return Objective{}, errors.New("objectives store: postgres not configured")
	}
	if !isValidStatus(status) {
		return Objective{}, fmt.Errorf("invalid status %q (allowed: %s)", status, strings.Join(ValidStatuses, ", "))
	}

	var q string
	var args []any
	if notes != nil {
		q = `
			UPDATE harness.objectives
			SET status = $1, notes = $2, updated_at = now()
			WHERE id = $3
			RETURNING id, engagement_id, title, phase, status, depends_on, COALESCE(notes, ''), created_at, updated_at
		`
		args = []any{status, *notes, id}
	} else {
		q = `
			UPDATE harness.objectives
			SET status = $1, updated_at = now()
			WHERE id = $2
			RETURNING id, engagement_id, title, phase, status, depends_on, COALESCE(notes, ''), created_at, updated_at
		`
		args = []any{status, id}
	}

	var out Objective
	err := o.pool.QueryRow(ctx, q, args...).Scan(&out.ID, &out.EngagementID, &out.Title, &out.Phase, &out.Status, &out.DependsOn, &out.Notes, &out.CreatedAt, &out.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Objective{}, fmt.Errorf("objective %d %w", id, ErrNotFound)
	}
	if err != nil {
		return Objective{}, fmt.Errorf("update objective %d: %w", id, err)
	}
	return out, nil
}

func nullString(s string) any {
	if s == "" {
		return nil
	}
	return s
}
