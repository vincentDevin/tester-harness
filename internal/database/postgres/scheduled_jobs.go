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

const (
	JobKindPlaybook   = "playbook"
	JobKindDiscovery  = "discovery"
	JobKindTrigger    = "trigger"
	JobKindValidation = "validation"
)

var ValidJobKinds = []string{JobKindPlaybook, JobKindDiscovery, JobKindTrigger, JobKindValidation}

func isValidJobKind(k string) bool {
	for _, v := range ValidJobKinds {
		if v == k {
			return true
		}
	}
	return false
}

type ScheduledJob struct {
	ID           int64           `json:"id"`
	Name         string          `json:"name"`
	EngagementID *int64          `json:"engagement_id,omitempty"`
	Kind         string          `json:"kind"`
	Spec         json.RawMessage `json:"spec"`
	Cron         string          `json:"cron"`
	Enabled      bool            `json:"enabled"`
	LastRunAt    *time.Time      `json:"last_run_at,omitempty"`
	NextRunAt    *time.Time      `json:"next_run_at,omitempty"`
	CreatedAt    time.Time       `json:"created_at"`
}

type ScheduledJobs struct {
	pool *Pool
}

func NewScheduledJobs(pool *Pool) *ScheduledJobs {
	if pool == nil {
		return nil
	}
	return &ScheduledJobs{pool: pool}
}

const scheduledJobColumns = `
	id, name, engagement_id, kind, spec, cron, enabled, last_run_at, next_run_at, created_at`

func scanScheduledJob(row pgx.Row, out *ScheduledJob) error {
	return row.Scan(
		&out.ID, &out.Name, &out.EngagementID, &out.Kind, &out.Spec,
		&out.Cron, &out.Enabled, &out.LastRunAt, &out.NextRunAt, &out.CreatedAt,
	)
}

func jsonbOrEmpty(j json.RawMessage) []byte {
	if len(j) == 0 || string(j) == "null" {
		return []byte("{}")
	}
	return []byte(j)
}

func (s *ScheduledJobs) Create(ctx context.Context, in ScheduledJob) (ScheduledJob, error) {
	if s == nil {
		return ScheduledJob{}, errors.New("scheduled jobs store: postgres not configured")
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		return ScheduledJob{}, errors.New("name is required")
	}
	if !isValidJobKind(in.Kind) {
		return ScheduledJob{}, fmt.Errorf("invalid kind %q (allowed: %s)", in.Kind, strings.Join(ValidJobKinds, ", "))
	}
	if strings.TrimSpace(in.Cron) == "" {
		return ScheduledJob{}, errors.New("cron is required")
	}

	const q = `
		INSERT INTO harness.scheduled_jobs
			(name, engagement_id, kind, spec, cron, enabled, last_run_at, next_run_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		RETURNING ` + scheduledJobColumns
	var out ScheduledJob
	err := scanScheduledJob(s.pool.QueryRow(ctx, q,
		in.Name, in.EngagementID, in.Kind, jsonbOrEmpty(in.Spec),
		in.Cron, in.Enabled, in.LastRunAt, in.NextRunAt,
	), &out)
	if err != nil {
		return ScheduledJob{}, fmt.Errorf("insert scheduled job: %w", err)
	}
	return out, nil
}

func (s *ScheduledJobs) Get(ctx context.Context, id int64) (ScheduledJob, error) {
	if s == nil {
		return ScheduledJob{}, errors.New("scheduled jobs store: postgres not configured")
	}
	const q = `SELECT ` + scheduledJobColumns + ` FROM harness.scheduled_jobs WHERE id = $1`
	var out ScheduledJob
	err := scanScheduledJob(s.pool.QueryRow(ctx, q, id), &out)
	if errors.Is(err, pgx.ErrNoRows) {
		return ScheduledJob{}, fmt.Errorf("scheduled job %d %w", id, ErrNotFound)
	}
	if err != nil {
		return ScheduledJob{}, fmt.Errorf("get scheduled job %d: %w", id, err)
	}
	return out, nil
}

func (s *ScheduledJobs) List(ctx context.Context, enabledOnly bool) ([]ScheduledJob, error) {
	if s == nil {
		return nil, errors.New("scheduled jobs store: postgres not configured")
	}
	q := `SELECT ` + scheduledJobColumns + ` FROM harness.scheduled_jobs`
	if enabledOnly {
		q += ` WHERE enabled = TRUE`
	}
	q += ` ORDER BY id DESC`

	return collect(ctx, s.pool, "list scheduled jobs", func(r pgx.Row) (j ScheduledJob, err error) {
		err = scanScheduledJob(r, &j)
		return j, err
	}, q)
}

func (s *ScheduledJobs) ListEnabled(ctx context.Context) ([]ScheduledJob, error) {
	return s.List(ctx, true)
}

func (s *ScheduledJobs) Delete(ctx context.Context, id int64) error {
	if s == nil {
		return errors.New("scheduled jobs store: postgres not configured")
	}
	cmd, err := s.pool.Exec(ctx, `DELETE FROM harness.scheduled_jobs WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("delete scheduled job %d: %w", id, err)
	}
	if cmd.RowsAffected() == 0 {
		return fmt.Errorf("scheduled job %d %w", id, ErrNotFound)
	}
	return nil
}

// DisableForEngagement disables every enabled job of an engagement and
// returns how many it changed.
func (s *ScheduledJobs) DisableForEngagement(ctx context.Context, engagementID int64) (int64, error) {
	if s == nil {
		return 0, errors.New("scheduled jobs store: postgres not configured")
	}
	cmd, err := s.pool.Exec(ctx,
		`UPDATE harness.scheduled_jobs SET enabled = false WHERE engagement_id = $1 AND enabled`, engagementID)
	if err != nil {
		return 0, fmt.Errorf("disable scheduled jobs for engagement %d: %w", engagementID, err)
	}
	return cmd.RowsAffected(), nil
}

func (s *ScheduledJobs) SetEnabled(ctx context.Context, id int64, enabled bool) error {
	if s == nil {
		return errors.New("scheduled jobs store: postgres not configured")
	}
	cmd, err := s.pool.Exec(ctx,
		`UPDATE harness.scheduled_jobs SET enabled = $1 WHERE id = $2`, enabled, id)
	if err != nil {
		return fmt.Errorf("set enabled on scheduled job %d: %w", id, err)
	}
	if cmd.RowsAffected() == 0 {
		return fmt.Errorf("scheduled job %d %w", id, ErrNotFound)
	}
	return nil
}

func (s *ScheduledJobs) UpdateRunTimes(ctx context.Context, id int64, last, next *time.Time) error {
	if s == nil {
		return errors.New("scheduled jobs store: postgres not configured")
	}
	cmd, err := s.pool.Exec(ctx,
		`UPDATE harness.scheduled_jobs SET last_run_at = $1, next_run_at = $2 WHERE id = $3`,
		last, next, id)
	if err != nil {
		return fmt.Errorf("update run times on scheduled job %d: %w", id, err)
	}
	if cmd.RowsAffected() == 0 {
		return fmt.Errorf("scheduled job %d %w", id, ErrNotFound)
	}
	return nil
}
