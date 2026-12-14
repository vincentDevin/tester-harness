package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// Validation run statuses and result verdicts mirror the migration's CHECKs.
const (
	ValidationStatusRunning = "running"
	ValidationStatusOK      = "ok"
	ValidationStatusError   = "error"
	ValidationStatusPartial = "partial"

	ValidationVerdictDetected = "detected"
	ValidationVerdictMissed   = "missed"
	ValidationVerdictUnknown  = "unknown"
	ValidationVerdictError    = "error"
)

// ValidationRun is one firing of a validation job.
type ValidationRun struct {
	ID           int64      `json:"id"`
	JobRunID     int64      `json:"job_run_id"`
	EngagementID int64      `json:"engagement_id"`
	StartedAt    time.Time  `json:"started_at"`
	FinishedAt   *time.Time `json:"finished_at,omitempty"`
	Status       string     `json:"status"`
}

// ValidationResult is one (technique, box) pair's outcome in a run.
type ValidationResult struct {
	RunID         int64  `json:"run_id"`
	TechniqueID   string `json:"technique_id"`
	Box           string `json:"box"`
	ATTCK         string `json:"attck_technique_id,omitempty"`
	Verdict       string `json:"verdict"`
	MatchBasis    string `json:"match_basis,omitempty"`
	RuleID        string `json:"rule_id,omitempty"`
	LatencyMS     *int64 `json:"latency_ms,omitempty"`
	ObservationID *int64 `json:"observation_id,omitempty"`
}

var errNoValidationStore = errors.New("validation runs store: postgres not configured")

// ValidationRuns stores continuous-validation runs and their results.
type ValidationRuns struct {
	pool *Pool
}

// NewValidationRuns returns a store over the pool, or nil if it is nil.
func NewValidationRuns(pool *Pool) *ValidationRuns {
	if pool == nil {
		return nil
	}
	return &ValidationRuns{pool: pool}
}

// StartRun opens a run in the running state and returns its id.
func (s *ValidationRuns) StartRun(ctx context.Context, jobRunID, engagementID int64) (int64, error) {
	if s == nil || s.pool == nil {
		return 0, errNoValidationStore
	}
	var id int64
	err := s.pool.QueryRow(ctx, `
		INSERT INTO harness.validation_runs (job_run_id, engagement_id, status)
		VALUES ($1, $2, 'running') RETURNING id`, jobRunID, engagementID).Scan(&id)
	if err != nil {
		return 0, fmt.Errorf("start validation run: %w", err)
	}
	return id, nil
}

// RecordResult upserts one pair's result into a run.
func (s *ValidationRuns) RecordResult(ctx context.Context, in ValidationResult) error {
	if s == nil || s.pool == nil {
		return errNoValidationStore
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO harness.validation_results
			(run_id, technique_id, box, attck_technique_id, verdict, match_basis, rule_id, latency_ms, observation_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
		ON CONFLICT (run_id, technique_id, box) DO UPDATE SET
			attck_technique_id = EXCLUDED.attck_technique_id, verdict = EXCLUDED.verdict,
			match_basis = EXCLUDED.match_basis, rule_id = EXCLUDED.rule_id,
			latency_ms = EXCLUDED.latency_ms, observation_id = EXCLUDED.observation_id`,
		in.RunID, in.TechniqueID, in.Box, in.ATTCK, in.Verdict, in.MatchBasis, in.RuleID, in.LatencyMS, in.ObservationID)
	if err != nil {
		return fmt.Errorf("record validation result: %w", err)
	}
	return nil
}

// FinishRun closes a run with a final status (ok, error or partial).
func (s *ValidationRuns) FinishRun(ctx context.Context, runID int64, status string) error {
	if s == nil || s.pool == nil {
		return errNoValidationStore
	}
	_, err := s.pool.Exec(ctx, `
		UPDATE harness.validation_runs SET status = $2, finished_at = now() WHERE id = $1`, runID, status)
	if err != nil {
		return fmt.Errorf("finish validation run: %w", err)
	}
	return nil
}

// Results returns a run's results, ordered by (technique, box).
func (s *ValidationRuns) Results(ctx context.Context, runID int64) ([]ValidationResult, error) {
	if s == nil || s.pool == nil {
		return nil, errNoValidationStore
	}
	rows, err := s.pool.Query(ctx, `
		SELECT run_id, technique_id, box, attck_technique_id, verdict, match_basis, rule_id, latency_ms, observation_id
		FROM harness.validation_results WHERE run_id = $1
		ORDER BY technique_id, box`, runID)
	if err != nil {
		return nil, fmt.Errorf("list validation results: %w", err)
	}
	defer rows.Close()
	var out []ValidationResult
	for rows.Next() {
		var r ValidationResult
		if err := rows.Scan(&r.RunID, &r.TechniqueID, &r.Box, &r.ATTCK, &r.Verdict,
			&r.MatchBasis, &r.RuleID, &r.LatencyMS, &r.ObservationID); err != nil {
			return nil, fmt.Errorf("scan validation result: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// RunsForJob returns a scheduled job's validation runs, newest first, found via
// their job runs. Used to read a job's history and to find the previous run for
// drift.
func (s *ValidationRuns) RunsForJob(ctx context.Context, jobID int64, limit int) ([]ValidationRun, error) {
	if s == nil || s.pool == nil {
		return nil, errNoValidationStore
	}
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `
		SELECT vr.id, vr.job_run_id, vr.engagement_id, vr.started_at, vr.finished_at, vr.status
		FROM harness.validation_runs vr
		JOIN harness.job_runs jr ON jr.id = vr.job_run_id
		WHERE jr.job_id = $1
		ORDER BY vr.started_at DESC, vr.id DESC
		LIMIT $2`, jobID, limit)
	if err != nil {
		return nil, fmt.Errorf("list validation runs: %w", err)
	}
	defer rows.Close()
	var out []ValidationRun
	for rows.Next() {
		var r ValidationRun
		if err := rows.Scan(&r.ID, &r.JobRunID, &r.EngagementID, &r.StartedAt, &r.FinishedAt, &r.Status); err != nil {
			return nil, fmt.Errorf("scan validation run: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
