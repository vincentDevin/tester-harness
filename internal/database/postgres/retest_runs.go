package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// A retest run's lifecycle.
const (
	RetestPending     = "pending"
	RetestRunning     = "running"
	RetestFinished    = "finished"
	RetestInterrupted = "interrupted"
)

// What re-running a finding's check showed.
const (
	RetestOutcomeStillVulnerable = "still_vulnerable"
	RetestOutcomeFixed           = "fixed"
	RetestOutcomeRegressed       = "regressed"
	RetestOutcomeInconclusive    = "inconclusive"
	RetestOutcomeRefused         = "refused"
	RetestOutcomeNotRetestable   = "not_retestable"
)

// ErrRetestNotPending is a start of a run that is not waiting to start.
var ErrRetestNotPending = errors.New("the retest run is not pending")

// RetestRuns keeps retest runs and their results.
type RetestRuns struct{ pool *Pool }

// NewRetestRuns returns the store over pool, or nil without one.
func NewRetestRuns(pool *Pool) *RetestRuns {
	if pool == nil {
		return nil
	}
	return &RetestRuns{pool: pool}
}

// RetestRun is one retest of a baseline engagement.
type RetestRun struct {
	ID                   int64  `json:"id"`
	BaselineEngagementID int64  `json:"baseline_engagement_id"`
	RetestEngagementID   int64  `json:"retest_engagement_id"`
	Status               string `json:"status"`
	RequestedBy          string `json:"requested_by,omitempty"`
	// FindingIDs are the baseline findings the run re-checks.
	FindingIDs []int64 `json:"finding_ids"`
	// NeedsSecrets names the secrets the run must be given to start.
	NeedsSecrets []string   `json:"needs_secrets"`
	CreatedAt    time.Time  `json:"created_at"`
	StartedAt    *time.Time `json:"started_at,omitempty"`
	FinishedAt   *time.Time `json:"finished_at,omitempty"`
}

// RetestResult is what a run showed about one finding.
type RetestResult struct {
	RunID        int64           `json:"retest_run_id"`
	FindingID    int64           `json:"finding_id"`
	Outcome      string          `json:"outcome"`
	Answered     bool            `json:"answered"`
	Detail       string          `json:"detail,omitempty"`
	Proof        json.RawMessage `json:"proof,omitempty"`
	ExecutionIDs []string        `json:"execution_ids"`
	CheckedAt    time.Time       `json:"checked_at"`
}

const retestRunColumns = `id, baseline_engagement_id, retest_engagement_id, status, requested_by, finding_ids, needs_secrets, created_at, started_at, finished_at`

func scanRetestRun(row pgx.Row) (RetestRun, error) {
	var r RetestRun
	err := row.Scan(&r.ID, &r.BaselineEngagementID, &r.RetestEngagementID, &r.Status, &r.RequestedBy, &r.FindingIDs, &r.NeedsSecrets, &r.CreatedAt, &r.StartedAt, &r.FinishedAt)
	return r, err
}

// ErrRetestUnauthorized is a retest of a baseline whose client authorization
// does not cover new testing now.
var ErrRetestUnauthorized = errors.New("the baseline's client authorization does not cover a retest now")

// OpenRetest is a retest to set up: the baseline it re-verifies, the findings
// it re-checks, the secrets it must be given, and its RoE draft.
type OpenRetest struct {
	BaselineID   int64
	FindingIDs   []int64
	NeedsSecrets []string
	Document     json.RawMessage
	Narrative    string
	RequestedBy  string
	// At is when the authorization must cover the retest; zero is now.
	At time.Time
}

// Open sets up a retest of the baseline in one transaction: a planned
// engagement on the same target, under the same authorization, naming the
// baseline; its RoE draft; and its pending run. A retest is new testing: it
// is refused unless the baseline's authorization covers it now, and it runs
// only once its own RoE is signed.
func (r *RetestRuns) Open(ctx context.Context, in OpenRetest) (RetestRun, RoEDocument, error) {
	if r == nil {
		return RetestRun{}, RoEDocument{}, errors.New("retest runs store: postgres not configured")
	}
	canon, err := canonicalDraft(in.Document, in.Narrative)
	if err != nil {
		return RetestRun{}, RoEDocument{}, err
	}
	if in.At.IsZero() {
		in.At = time.Now()
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return RetestRun{}, RoEDocument{}, fmt.Errorf("begin retest: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var name, target, role, opsec string
	var targetID uuid.UUID
	var authz *int64
	err = tx.QueryRow(ctx, `SELECT name, target, target_id, authorization_id, COALESCE(role_id, ''), opsec
		FROM harness.engagements WHERE id = $1 FOR SHARE`, in.BaselineID).Scan(&name, &target, &targetID, &authz, &role, &opsec)
	if errors.Is(err, pgx.ErrNoRows) {
		return RetestRun{}, RoEDocument{}, fmt.Errorf("engagement %d %w", in.BaselineID, ErrNotFound)
	}
	if err != nil {
		return RetestRun{}, RoEDocument{}, fmt.Errorf("read the baseline: %w", err)
	}
	if authz == nil {
		return RetestRun{}, RoEDocument{}, fmt.Errorf("%w: the baseline cites no signed client authorization", ErrRetestUnauthorized)
	}
	auth, err := loadAuthorization(ctx, tx, *authz)
	if err != nil {
		return RetestRun{}, RoEDocument{}, err
	}
	if ok, why := auth.CoversAt(in.At); !ok {
		return RetestRun{}, RoEDocument{}, fmt.Errorf("%w: %s", ErrRetestUnauthorized, why)
	}

	var engID int64
	if err := tx.QueryRow(ctx, `INSERT INTO harness.engagements
		(name, target, role_id, status, target_id, authorization_id, opsec, baseline_engagement_id)
		VALUES ($1, $2, NULLIF($3, ''), 'planned', $4, $5, $6, $7) RETURNING id`,
		"Retest of "+name, target, role, targetID, authz, opsec, in.BaselineID).Scan(&engID); err != nil {
		return RetestRun{}, RoEDocument{}, fmt.Errorf("create the retest engagement: %w", err)
	}
	draft, err := saveDraft(ctx, tx, engID, canon, in.Narrative, in.RequestedBy)
	if err != nil {
		return RetestRun{}, RoEDocument{}, err
	}
	ids, secrets := in.FindingIDs, in.NeedsSecrets
	if ids == nil {
		ids = []int64{}
	}
	if secrets == nil {
		secrets = []string{}
	}
	run, err := scanRetestRun(tx.QueryRow(ctx, `INSERT INTO harness.retest_runs
		(baseline_engagement_id, retest_engagement_id, requested_by, finding_ids, needs_secrets)
		VALUES ($1, $2, $3, $4, $5) RETURNING `+retestRunColumns, in.BaselineID, engID, in.RequestedBy, ids, secrets))
	if err != nil {
		return RetestRun{}, RoEDocument{}, fmt.Errorf("create retest run: %w", err)
	}
	return run, draft, tx.Commit(ctx)
}

// RetestCandidate is a baseline finding a retest re-checks, and its status.
type RetestCandidate struct {
	ID     int64
	Status string
}

// Candidates returns the baseline's findings a retest re-checks: those open,
// confirmed or remediated, and of ids only those, by id. A finding dismissed
// as an accepted risk or a false positive is not re-checked.
func (r *RetestRuns) Candidates(ctx context.Context, baselineID int64, ids []int64) ([]RetestCandidate, error) {
	if r == nil {
		return nil, errors.New("retest runs store: postgres not configured")
	}
	if ids == nil {
		ids = []int64{}
	}
	return collect(ctx, r.pool, "read retest candidates", func(row pgx.Row) (c RetestCandidate, err error) {
		err = row.Scan(&c.ID, &c.Status)
		return c, err
	}, `SELECT id, status FROM harness.vulnerabilities
		WHERE engagement_id = $1 AND status IN ('open', 'confirmed', 'remediated')
		  AND (cardinality($2::bigint[]) = 0 OR id = ANY($2)) ORDER BY id`, baselineID, ids)
}

// PendingFor returns the retest engagement's run while it waits to start.
func (r *RetestRuns) PendingFor(ctx context.Context, retestEngagementID int64) (RetestRun, error) {
	if r == nil {
		return RetestRun{}, errors.New("retest runs store: postgres not configured")
	}
	run, err := scanRetestRun(r.pool.QueryRow(ctx, `SELECT `+retestRunColumns+` FROM harness.retest_runs
		WHERE retest_engagement_id = $1 AND status = $2`, retestEngagementID, RetestPending))
	if errors.Is(err, pgx.ErrNoRows) {
		return RetestRun{}, ErrNotFound
	}
	if err != nil {
		return RetestRun{}, fmt.Errorf("read retest run: %w", err)
	}
	return run, nil
}

// Get returns a run.
func (r *RetestRuns) Get(ctx context.Context, id int64) (RetestRun, error) {
	if r == nil {
		return RetestRun{}, errors.New("retest runs store: postgres not configured")
	}
	run, err := scanRetestRun(r.pool.QueryRow(ctx, `SELECT `+retestRunColumns+` FROM harness.retest_runs WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return RetestRun{}, ErrNotFound
	}
	if err != nil {
		return RetestRun{}, fmt.Errorf("read retest run: %w", err)
	}
	return run, nil
}

// Start moves a pending run to running; a run in any other state is not
// started again.
func (r *RetestRuns) Start(ctx context.Context, id int64) (RetestRun, error) {
	return r.move(ctx, id, RetestPending, RetestRunning, "started_at")
}

// Finish moves a running run to finished.
func (r *RetestRuns) Finish(ctx context.Context, id int64) (RetestRun, error) {
	return r.move(ctx, id, RetestRunning, RetestFinished, "finished_at")
}

func (r *RetestRuns) move(ctx context.Context, id int64, from, to, stamp string) (RetestRun, error) {
	if r == nil {
		return RetestRun{}, errors.New("retest runs store: postgres not configured")
	}
	run, err := scanRetestRun(r.pool.QueryRow(ctx, `UPDATE harness.retest_runs SET status = $3, `+stamp+` = now()
		WHERE id = $1 AND status = $2 RETURNING `+retestRunColumns, id, from, to))
	if errors.Is(err, pgx.ErrNoRows) && from == RetestPending {
		return RetestRun{}, ErrRetestNotPending
	}
	if err != nil {
		return RetestRun{}, fmt.Errorf("retest run %d to %s: %w", id, to, err)
	}
	return run, nil
}

// Interrupt marks every run still running as interrupted: at start-up, none
// of them can still be.
func (r *RetestRuns) Interrupt(ctx context.Context) (int64, error) {
	if r == nil {
		return 0, errors.New("retest runs store: postgres not configured")
	}
	tag, err := r.pool.Exec(ctx, `UPDATE harness.retest_runs SET status = $1, finished_at = now() WHERE status = $2`,
		RetestInterrupted, RetestRunning)
	if err != nil {
		return 0, fmt.Errorf("interrupt retest runs: %w", err)
	}
	return tag.RowsAffected(), nil
}

// Record keeps a finding's result in a run, replacing an earlier one.
func (r *RetestRuns) Record(ctx context.Context, res RetestResult) error {
	if r == nil {
		return errors.New("retest runs store: postgres not configured")
	}
	ids := res.ExecutionIDs
	if ids == nil {
		ids = []string{}
	}
	var proof []byte
	if len(res.Proof) > 0 {
		proof = res.Proof
	}
	if _, err := r.pool.Exec(ctx, `
		INSERT INTO harness.retest_results (retest_run_id, finding_id, outcome, answered, detail, proof, execution_ids)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (retest_run_id, finding_id) DO UPDATE SET outcome = EXCLUDED.outcome, answered = EXCLUDED.answered,
			detail = EXCLUDED.detail, proof = EXCLUDED.proof, execution_ids = EXCLUDED.execution_ids, checked_at = now()`,
		res.RunID, res.FindingID, res.Outcome, res.Answered, res.Detail, proof, ids); err != nil {
		return fmt.Errorf("record retest result: %w", err)
	}
	return nil
}

// Results returns a run's results, by finding.
func (r *RetestRuns) Results(ctx context.Context, runID int64) ([]RetestResult, error) {
	if r == nil {
		return nil, errors.New("retest runs store: postgres not configured")
	}
	return collect(ctx, r.pool, "read retest results", func(row pgx.Row) (x RetestResult, err error) {
		var proof []byte
		if err = row.Scan(&x.RunID, &x.FindingID, &x.Outcome, &x.Answered, &x.Detail, &proof, &x.ExecutionIDs, &x.CheckedAt); err != nil {
			return x, err
		}
		x.Proof = proof
		return x, nil
	}, `SELECT retest_run_id, finding_id, outcome, answered, detail, proof, execution_ids, checked_at
		FROM harness.retest_results WHERE retest_run_id = $1 ORDER BY finding_id`, runID)
}

// ForEngagement returns the retests of an engagement, and the run of a
// retest engagement, newest first.
func (r *RetestRuns) ForEngagement(ctx context.Context, engagementID int64) ([]RetestRun, error) {
	if r == nil {
		return nil, errors.New("retest runs store: postgres not configured")
	}
	return collect(ctx, r.pool, "read retest runs", scanRetestRun, `SELECT `+retestRunColumns+` FROM harness.retest_runs
		WHERE baseline_engagement_id = $1 OR retest_engagement_id = $1 ORDER BY id DESC`, engagementID)
}
