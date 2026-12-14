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
	JobRunRunning = "running"
	JobRunOK      = "ok"
	JobRunError   = "error"
	JobRunPartial = "partial"
)

var ValidJobRunStatuses = []string{JobRunRunning, JobRunOK, JobRunError, JobRunPartial}

func isValidJobRunStatus(s string) bool {
	for _, v := range ValidJobRunStatuses {
		if v == s {
			return true
		}
	}
	return false
}

type JobRun struct {
	ID           int64           `json:"id"`
	JobID        *int64          `json:"job_id"` // nil once the job is deleted; its runs are kept
	EngagementID *int64          `json:"engagement_id,omitempty"`
	StartedAt    time.Time       `json:"started_at"`
	FinishedAt   *time.Time      `json:"finished_at,omitempty"`
	Status       string          `json:"status"`
	Summary      string          `json:"summary"`
	Output       json.RawMessage `json:"output"`
}

type JobRuns struct {
	pool *Pool
}

func NewJobRuns(pool *Pool) *JobRuns {
	if pool == nil {
		return nil
	}
	return &JobRuns{pool: pool}
}

const jobRunColumns = `
	id, job_id, engagement_id, started_at, finished_at, status, summary, output`

func scanJobRun(row pgx.Row, out *JobRun) error {
	return row.Scan(
		&out.ID, &out.JobID, &out.EngagementID, &out.StartedAt, &out.FinishedAt,
		&out.Status, &out.Summary, &out.Output,
	)
}

func (r *JobRuns) Start(ctx context.Context, jobID int64, engagementID *int64) (int64, error) {
	if r == nil {
		return 0, errors.New("job runs store: postgres not configured")
	}
	const q = `
		INSERT INTO harness.job_runs (job_id, engagement_id, status)
		VALUES ($1, $2, 'running')
		RETURNING id`
	var id int64
	if err := r.pool.QueryRow(ctx, q, jobID, engagementID).Scan(&id); err != nil {
		return 0, fmt.Errorf("start job run for job %d: %w", jobID, err)
	}
	return id, nil
}

func (r *JobRuns) Finish(ctx context.Context, id int64, status, summary string, output json.RawMessage) error {
	if r == nil {
		return errors.New("job runs store: postgres not configured")
	}
	if !isValidJobRunStatus(status) {
		return fmt.Errorf("invalid status %q (allowed: %s)", status, strings.Join(ValidJobRunStatuses, ", "))
	}
	if status == JobRunRunning {
		return errors.New("finish requires a terminal status (ok, error, or partial)")
	}
	const q = `
		UPDATE harness.job_runs
		SET status = $1, summary = $2, output = $3, finished_at = now()
		WHERE id = $4`
	cmd, err := r.pool.Exec(ctx, q, status, summary, jsonbOrEmpty(output), id)
	if err != nil {
		return fmt.Errorf("finish job run %d: %w", id, err)
	}
	if cmd.RowsAffected() == 0 {
		return fmt.Errorf("job run %d %w", id, ErrNotFound)
	}
	return nil
}

func (r *JobRuns) listBy(ctx context.Context, whereCol string, id int64) ([]JobRun, error) {
	q := `SELECT ` + jobRunColumns + ` FROM harness.job_runs WHERE ` + whereCol + ` = $1 ORDER BY started_at DESC, id DESC`
	return collect(ctx, r.pool, "list job runs by "+whereCol, func(row pgx.Row) (jr JobRun, err error) {
		err = scanJobRun(row, &jr)
		return jr, err
	}, q, id)
}

func (r *JobRuns) ListByJob(ctx context.Context, jobID int64) ([]JobRun, error) {
	if r == nil {
		return nil, errors.New("job runs store: postgres not configured")
	}
	return r.listBy(ctx, "job_id", jobID)
}

func (r *JobRuns) ListByEngagement(ctx context.Context, engagementID int64) ([]JobRun, error) {
	if r == nil {
		return nil, errors.New("job runs store: postgres not configured")
	}
	return r.listBy(ctx, "engagement_id", engagementID)
}
