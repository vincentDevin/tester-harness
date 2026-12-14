package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"tester-harness/internal/outcome"
	"tester-harness/internal/proof"

	"github.com/jackc/pgx/v5"
)

// CoverageFunc returns an engagement's ATT&CK coverage roll-up, or nil when
// the deployment has none. It is a seam because the coverage grid builds on
// this package, so this package cannot import it.
type CoverageFunc func(ctx context.Context, engagementID int64) *outcome.Coverage

// EngagementOutcomes writes an engagement's outcome ledger: the structured,
// reproducible record of what the engagement produced, at what cost and under
// which methodology, computed from recorded facts at close.
type EngagementOutcomes struct {
	pool     *Pool
	coverage CoverageFunc
}

// NewEngagementOutcomes returns the store over pool, or nil without one.
func NewEngagementOutcomes(pool *Pool) *EngagementOutcomes {
	if pool == nil {
		return nil
	}
	return &EngagementOutcomes{pool: pool}
}

// SetCoverage makes the ledger record the engagement's coverage roll-up.
func (s *EngagementOutcomes) SetCoverage(fn CoverageFunc) {
	if s != nil {
		s.coverage = fn
	}
}

// CoverageFor returns the engagement's coverage roll-up, or nil when the
// ledger has no coverage source. It is read before the close's transaction:
// the grid reads through the pool, and holding a transaction while doing so
// could exhaust a small pool. The roll-up is therefore advisory — its
// CoverageAt names when it was read, and a concurrent write can make it a
// slightly earlier snapshot than the facts stored beside it.
func (s *EngagementOutcomes) CoverageFor(ctx context.Context, engagementID int64) *outcome.Coverage {
	if s == nil || s.coverage == nil {
		return nil
	}
	c := s.coverage(ctx, engagementID)
	if c != nil {
		c.CoverageAt = time.Now().UTC().Truncate(0)
	}
	return c
}

// WriteTx computes the engagement's ledger from the facts read through tx and
// writes it there, so the row and the engagement's close commit together.
// Finishing an engagement again rewrites its one row.
func (s *EngagementOutcomes) WriteTx(ctx context.Context, tx pgx.Tx, eng Engagement, coverage *outcome.Coverage) (outcome.Outcome, error) {
	if s == nil {
		return outcome.Outcome{}, errors.New("engagement outcomes store: postgres not configured")
	}
	if tx == nil {
		return outcome.Outcome{}, errors.New("engagement outcomes: no transaction")
	}
	o, err := outcome.Compute(ctx, &engagementFacts{db: tx, id: eng.ID, coverage: coverage})
	if err != nil {
		return outcome.Outcome{}, fmt.Errorf("compute engagement %d outcome: %w", eng.ID, err)
	}
	cols, err := marshalOutcome(o)
	if err != nil {
		return outcome.Outcome{}, err
	}

	const q = `
		INSERT INTO harness.engagement_outcomes
			(engagement_id, target, target_version, role_id, opsec, roe_id, roe_content_hash,
			 campaign_techniques, findings_by_disposition, findings_by_severity, retest,
			 attempts, coverage, scope_coverage, cost, priority_mix, mitigations)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
		ON CONFLICT (engagement_id) DO UPDATE SET
			target = EXCLUDED.target,
			target_version = EXCLUDED.target_version,
			role_id = EXCLUDED.role_id,
			opsec = EXCLUDED.opsec,
			roe_id = EXCLUDED.roe_id,
			roe_content_hash = EXCLUDED.roe_content_hash,
			campaign_techniques = EXCLUDED.campaign_techniques,
			findings_by_disposition = EXCLUDED.findings_by_disposition,
			findings_by_severity = EXCLUDED.findings_by_severity,
			retest = EXCLUDED.retest,
			attempts = EXCLUDED.attempts,
			coverage = EXCLUDED.coverage,
			scope_coverage = EXCLUDED.scope_coverage,
			cost = EXCLUDED.cost,
			priority_mix = EXCLUDED.priority_mix,
			mitigations = EXCLUDED.mitigations,
			computed_at = now()
		RETURNING computed_at, recompute_count, recomputed_at
	`
	var recomputedAt *time.Time
	if err := tx.QueryRow(ctx, q,
		o.EngagementID, o.Target, o.TargetVersion, o.RoleID, o.Opsec, o.RoEID, o.RoEContentHash,
		o.CampaignTechniques, cols.dispositions, cols.severities, cols.retest,
		cols.attempts, cols.coverage, cols.scope, cols.cost, cols.priorityMix, cols.mitigations,
	).Scan(&o.ComputedAt, &o.RecomputeCount, &recomputedAt); err != nil {
		return outcome.Outcome{}, fmt.Errorf("write engagement %d outcome: %w", eng.ID, err)
	}
	o.RecomputedAt = recomputedAt
	return o, nil
}

// outcomeColumns carries the marshaled JSON columns of an outcome row; an
// absent optional field stays nil so the column stores NULL.
type outcomeColumns struct {
	retest, coverage, priorityMix, mitigations, dispositions, severities, attempts, scope, cost []byte
}

// marshalOutcome encodes o's JSON columns.
func marshalOutcome(o outcome.Outcome) (outcomeColumns, error) {
	var c outcomeColumns
	var err error
	if o.Retest != nil {
		if c.retest, err = json.Marshal(o.Retest); err != nil {
			return c, fmt.Errorf("encode engagement %d retest: %w", o.EngagementID, err)
		}
	}
	if o.Coverage != nil {
		if c.coverage, err = json.Marshal(o.Coverage); err != nil {
			return c, fmt.Errorf("encode engagement %d coverage: %w", o.EngagementID, err)
		}
	}
	if o.PriorityMix != nil {
		if c.priorityMix, err = json.Marshal(o.PriorityMix); err != nil {
			return c, fmt.Errorf("encode engagement %d priority mix: %w", o.EngagementID, err)
		}
	}
	if o.Mitigations != nil {
		if c.mitigations, err = json.Marshal(o.Mitigations); err != nil {
			return c, fmt.Errorf("encode engagement %d mitigations: %w", o.EngagementID, err)
		}
	}
	if c.dispositions, err = json.Marshal(o.FindingsByDisposition); err != nil {
		return c, fmt.Errorf("encode engagement %d findings: %w", o.EngagementID, err)
	}
	if c.severities, err = json.Marshal(o.FindingsBySeverity); err != nil {
		return c, fmt.Errorf("encode engagement %d severities: %w", o.EngagementID, err)
	}
	if c.attempts, err = json.Marshal(o.Attempts); err != nil {
		return c, fmt.Errorf("encode engagement %d attempts: %w", o.EngagementID, err)
	}
	if c.scope, err = json.Marshal(o.ScopeCoverage); err != nil {
		return c, fmt.Errorf("encode engagement %d scope coverage: %w", o.EngagementID, err)
	}
	if c.cost, err = json.Marshal(o.Cost); err != nil {
		return c, fmt.Errorf("encode engagement %d cost: %w", o.EngagementID, err)
	}
	return c, nil
}

// Get returns the engagement's stored outcome ledger, or ErrNotFound when the
// engagement has no ledger row: it is still open, or was closed before the
// ledger landed.
func (s *EngagementOutcomes) Get(ctx context.Context, engagementID int64) (outcome.Outcome, error) {
	if s == nil {
		return outcome.Outcome{}, errors.New("engagement outcomes store: postgres not configured")
	}
	o, err := scanOutcome(s.pool.QueryRow(ctx, `
		SELECT engagement_id, target, target_version, role_id, opsec, roe_id, roe_content_hash,
		       campaign_techniques, findings_by_disposition, findings_by_severity, retest,
		       attempts, coverage, scope_coverage, cost, priority_mix, mitigations, computed_at,
		       recompute_count, recomputed_at
		FROM harness.engagement_outcomes WHERE engagement_id = $1`, engagementID))
	if errors.Is(err, pgx.ErrNoRows) {
		return outcome.Outcome{}, fmt.Errorf("engagement %d outcome: %w", engagementID, ErrNotFound)
	}
	if err != nil {
		return outcome.Outcome{}, fmt.Errorf("read engagement %d outcome: %w", engagementID, err)
	}
	return o, nil
}

// Recompute rewrites the engagement's ledger from its current facts and
// records that it was recomputed: the row's recompute_count advances and its
// recomputed_at is set, so a late change (a retest result, a re-triaged
// finding) is reflected explicitly, never silently. An engagement closed
// before the ledger landed gets its first row here.
func (s *EngagementOutcomes) Recompute(ctx context.Context, engagementID int64) (outcome.Outcome, error) {
	if s == nil {
		return outcome.Outcome{}, errors.New("engagement outcomes store: postgres not configured")
	}
	// The coverage grid reads through the pool; read it before the transaction
	// so the recompute never waits on a second connection.
	coverage := s.CoverageFor(ctx, engagementID)
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return outcome.Outcome{}, fmt.Errorf("begin engagement %d recompute: %w", engagementID, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := requireClosed(ctx, tx, engagementID); err != nil {
		return outcome.Outcome{}, err
	}
	o, err := outcome.Compute(ctx, &engagementFacts{db: tx, id: engagementID, coverage: coverage})
	if err != nil {
		return outcome.Outcome{}, fmt.Errorf("compute engagement %d outcome: %w", engagementID, err)
	}
	cols, err := marshalOutcome(o)
	if err != nil {
		return outcome.Outcome{}, err
	}

	const q = `
		INSERT INTO harness.engagement_outcomes
			(engagement_id, target, target_version, role_id, opsec, roe_id, roe_content_hash,
			 campaign_techniques, findings_by_disposition, findings_by_severity, retest,
			 attempts, coverage, scope_coverage, cost, priority_mix, mitigations, recompute_count, recomputed_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, 1, now())
		ON CONFLICT (engagement_id) DO UPDATE SET
			target = EXCLUDED.target,
			target_version = EXCLUDED.target_version,
			role_id = EXCLUDED.role_id,
			opsec = EXCLUDED.opsec,
			roe_id = EXCLUDED.roe_id,
			roe_content_hash = EXCLUDED.roe_content_hash,
			campaign_techniques = EXCLUDED.campaign_techniques,
			findings_by_disposition = EXCLUDED.findings_by_disposition,
			findings_by_severity = EXCLUDED.findings_by_severity,
			retest = EXCLUDED.retest,
			attempts = EXCLUDED.attempts,
			coverage = EXCLUDED.coverage,
			scope_coverage = EXCLUDED.scope_coverage,
			cost = EXCLUDED.cost,
			priority_mix = EXCLUDED.priority_mix,
			mitigations = EXCLUDED.mitigations,
			computed_at = now(),
			recompute_count = harness.engagement_outcomes.recompute_count + 1,
			recomputed_at = now()
		RETURNING computed_at, recompute_count, recomputed_at
	`
	var recomputedAt *time.Time
	if err := tx.QueryRow(ctx, q,
		o.EngagementID, o.Target, o.TargetVersion, o.RoleID, o.Opsec, o.RoEID, o.RoEContentHash,
		o.CampaignTechniques, cols.dispositions, cols.severities, cols.retest,
		cols.attempts, cols.coverage, cols.scope, cols.cost, cols.priorityMix, cols.mitigations,
	).Scan(&o.ComputedAt, &o.RecomputeCount, &recomputedAt); err != nil {
		return outcome.Outcome{}, fmt.Errorf("recompute engagement %d outcome: %w", engagementID, err)
	}
	o.RecomputedAt = recomputedAt
	if err := tx.Commit(ctx); err != nil {
		return outcome.Outcome{}, fmt.Errorf("commit engagement %d recompute: %w", engagementID, err)
	}
	return o, nil
}

// requireClosed refuses a recompute of an engagement that has not closed: the
// ledger is a product of a closed engagement's facts, and recomputing an open
// one would mint a row a later close must not inherit.
func requireClosed(ctx context.Context, db factReader, engagementID int64) error {
	var finishedAt *time.Time
	err := db.QueryRow(ctx, `SELECT finished_at FROM harness.engagements WHERE id = $1`, engagementID).Scan(&finishedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("engagement %d %w", engagementID, ErrNotFound)
	}
	if err != nil {
		return fmt.Errorf("read engagement %d close state: %w", engagementID, err)
	}
	if finishedAt == nil {
		return fmt.Errorf("engagement %d %w", engagementID, ErrEngagementNotClosed)
	}
	return nil
}

// scanOutcome reads one outcome row. A nullable JSONB column that is NULL
// leaves its field nil.
func scanOutcome(row pgx.Row) (outcome.Outcome, error) {
	var (
		o                                       outcome.Outcome
		retest, coverage, priority, mitigations []byte
		dispositions, severities                []byte
		attempts, scope, cost                   []byte
		recomputedAt                            *time.Time
	)
	err := row.Scan(
		&o.EngagementID, &o.Target, &o.TargetVersion, &o.RoleID, &o.Opsec, &o.RoEID, &o.RoEContentHash,
		&o.CampaignTechniques, &dispositions, &severities, &retest,
		&attempts, &coverage, &scope, &cost, &priority, &mitigations, &o.ComputedAt,
		&o.RecomputeCount, &recomputedAt,
	)
	if err != nil {
		return outcome.Outcome{}, err
	}
	o.RecomputedAt = recomputedAt
	if len(mitigations) > 0 {
		o.Mitigations = &outcome.Mitigations{}
		if err := json.Unmarshal(mitigations, o.Mitigations); err != nil {
			return outcome.Outcome{}, fmt.Errorf("decode mitigations: %w", err)
		}
	}
	if err := json.Unmarshal(dispositions, &o.FindingsByDisposition); err != nil {
		return outcome.Outcome{}, fmt.Errorf("decode findings by disposition: %w", err)
	}
	if err := json.Unmarshal(severities, &o.FindingsBySeverity); err != nil {
		return outcome.Outcome{}, fmt.Errorf("decode findings by severity: %w", err)
	}
	if err := json.Unmarshal(attempts, &o.Attempts); err != nil {
		return outcome.Outcome{}, fmt.Errorf("decode attempts: %w", err)
	}
	if err := json.Unmarshal(scope, &o.ScopeCoverage); err != nil {
		return outcome.Outcome{}, fmt.Errorf("decode scope coverage: %w", err)
	}
	if err := json.Unmarshal(cost, &o.Cost); err != nil {
		return outcome.Outcome{}, fmt.Errorf("decode cost: %w", err)
	}
	if retest != nil {
		o.Retest = &outcome.Retest{}
		if err := json.Unmarshal(retest, o.Retest); err != nil {
			return outcome.Outcome{}, fmt.Errorf("decode retest: %w", err)
		}
	}
	if coverage != nil {
		o.Coverage = &outcome.Coverage{}
		if err := json.Unmarshal(coverage, o.Coverage); err != nil {
			return outcome.Outcome{}, fmt.Errorf("decode coverage: %w", err)
		}
	}
	if priority != nil {
		if err := json.Unmarshal(priority, &o.PriorityMix); err != nil {
			return outcome.Outcome{}, fmt.Errorf("decode priority mix: %w", err)
		}
	}
	return o, nil
}

// factReader reads one engagement's facts: the close's transaction, so the
// ledger sees the same snapshot the close does.
type factReader interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// engagementFacts is one engagement's recorded facts.
type engagementFacts struct {
	db       factReader
	id       int64
	coverage *outcome.Coverage
}

func (f *engagementFacts) EngagementID() int64 { return f.id }

func (f *engagementFacts) Subject(ctx context.Context) (outcome.Subject, error) {
	var s outcome.Subject
	err := f.db.QueryRow(ctx, `
		SELECT e.target, COALESCE(e.target_version, ''), COALESCE(e.role_id, ''), COALESCE(e.opsec, ''),
		       e.current_roe_id, COALESCE(r.content_hash, '')
		FROM harness.engagements e
		LEFT JOIN harness.roe_documents r ON r.id = e.current_roe_id
		WHERE e.id = $1`, f.id).
		Scan(&s.Target, &s.TargetVersion, &s.RoleID, &s.Opsec, &s.RoEID, &s.RoEContentHash)
	if errors.Is(err, pgx.ErrNoRows) {
		return outcome.Subject{}, fmt.Errorf("engagement %d %w", f.id, ErrNotFound)
	}
	if err != nil {
		return outcome.Subject{}, fmt.Errorf("read engagement %d subject: %w", f.id, err)
	}
	return s, nil
}

func (f *engagementFacts) CampaignTechniques(ctx context.Context) ([]string, error) {
	return collect(ctx, f.db, "read campaign techniques", func(row pgx.Row) (string, error) {
		var id string
		err := row.Scan(&id)
		return id, err
	}, `SELECT attck_technique_id FROM harness.campaign_techniques
		WHERE engagement_id = $1 ORDER BY attck_technique_id`, f.id)
}

func (f *engagementFacts) Findings(ctx context.Context) (outcome.Findings, error) {
	rows, err := f.db.Query(ctx, `
		SELECT lower(severity), status, count(*)
		FROM harness.vulnerabilities
		WHERE engagement_id = $1
		GROUP BY lower(severity), status`, f.id)
	if err != nil {
		return outcome.Findings{}, fmt.Errorf("read engagement %d findings: %w", f.id, err)
	}
	defer rows.Close()
	out := outcome.Findings{ByDisposition: map[string]int{}, BySeverity: map[string]int{}}
	for rows.Next() {
		var severity, status string
		var n int
		if err := rows.Scan(&severity, &status, &n); err != nil {
			return outcome.Findings{}, fmt.Errorf("scan engagement %d findings: %w", f.id, err)
		}
		if severity == "" {
			// An empty severity is an explicit unknown bucket, not a dropped row.
			severity = "unknown"
		}
		out.BySeverity[severity] += n
		out.ByDisposition[status] += n
	}
	if err := rows.Err(); err != nil {
		return outcome.Findings{}, fmt.Errorf("read engagement %d findings: %w", f.id, err)
	}
	return out, nil
}

func (f *engagementFacts) Retest(ctx context.Context) (*outcome.Retest, error) {
	var r outcome.Retest
	var runs int
	// Scope: the latest finished run per finding. Unfinished runs are not
	// counted, and a finding re-checked across several finished runs is counted
	// once, from its latest finished run.
	err := f.db.QueryRow(ctx, `
		SELECT
			(SELECT count(*) FROM harness.retest_runs WHERE baseline_engagement_id = $1 AND status = 'finished'),
			count(*) FILTER (WHERE res.outcome = 'fixed'),
			count(*) FILTER (WHERE res.outcome = 'still_vulnerable'),
			count(*) FILTER (WHERE res.outcome = 'regressed'),
			count(*) FILTER (WHERE res.outcome = 'inconclusive'),
			count(*) FILTER (WHERE res.outcome = 'refused'),
			count(*) FILTER (WHERE res.outcome = 'not_retestable')
		FROM (
			SELECT DISTINCT ON (res.finding_id) res.outcome
			FROM harness.retest_results res
			JOIN harness.retest_runs run ON run.id = res.retest_run_id
			WHERE run.baseline_engagement_id = $1 AND run.status = 'finished'
			ORDER BY res.finding_id, run.finished_at DESC NULLS LAST, run.id DESC
		) res`, f.id).
		Scan(&runs, &r.Fixed, &r.StillVulnerable, &r.Regressed, &r.Inconclusive, &r.Refused, &r.NotRetestable)
	if err != nil {
		return nil, fmt.Errorf("read engagement %d retest results: %w", f.id, err)
	}
	if runs == 0 {
		return nil, nil
	}
	r.Runs = runs
	return &r, nil
}

func (f *engagementFacts) Attempts(ctx context.Context) (outcome.Attempts, error) {
	rows, err := f.db.Query(ctx, `
		SELECT outcome, failure_cause, count(*)
		FROM harness.exploit_attempts
		WHERE engagement_id = $1
		GROUP BY outcome, failure_cause`, f.id)
	if err != nil {
		return outcome.Attempts{}, fmt.Errorf("read engagement %d attempts: %w", f.id, err)
	}
	defer rows.Close()
	out := outcome.Attempts{ByOutcome: map[string]int{}, ByFailureCause: map[string]int{}}
	for rows.Next() {
		var result, cause string
		var n int
		if err := rows.Scan(&result, &cause, &n); err != nil {
			return outcome.Attempts{}, fmt.Errorf("scan engagement %d attempts: %w", f.id, err)
		}
		out.ByOutcome[result] += n
		// A non-succeeded attempt without a cause (rows written before the
		// cause value-set landed) is unexplained, not dropped.
		if cause == "" && result != OutcomeSucceeded && result != OutcomePlanned {
			cause = string(proof.CauseUnexplained)
		}
		if cause != "" {
			out.ByFailureCause[cause] += n
		}
	}
	if err := rows.Err(); err != nil {
		return outcome.Attempts{}, fmt.Errorf("read engagement %d attempts: %w", f.id, err)
	}
	return out, nil
}

func (f *engagementFacts) Coverage(context.Context) (*outcome.Coverage, error) {
	return f.coverage, nil
}

func (f *engagementFacts) ScopeCoverage(ctx context.Context) (map[string]int, error) {
	rows, err := f.db.Query(ctx, `
		SELECT state, count(*) FROM harness.engagement_scope_coverage
		WHERE engagement_id = $1 GROUP BY state`, f.id)
	if err != nil {
		return nil, fmt.Errorf("read engagement %d scope coverage: %w", f.id, err)
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var state string
		var n int
		if err := rows.Scan(&state, &n); err != nil {
			return nil, fmt.Errorf("scan engagement %d scope coverage: %w", f.id, err)
		}
		out[state] = n
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read engagement %d scope coverage: %w", f.id, err)
	}
	return out, nil
}

func (f *engagementFacts) Cost(ctx context.Context) (outcome.Cost, error) {
	var c outcome.Cost
	if err := f.db.QueryRow(ctx, `
		SELECT count(*), COALESCE(sum(duration_ms), 0) FROM harness.tool_runs
		WHERE engagement_id = $1`, f.id).Scan(&c.ToolCalls, &c.ToolDurationMS); err != nil {
		return outcome.Cost{}, fmt.Errorf("read engagement %d cost: %w", f.id, err)
	}
	return c, nil
}

// Mitigations counts the engagement's mitigations by status, nil when none was
// proposed. A validated one is the loop evidence the ledger carries.
func (f *engagementFacts) Mitigations(ctx context.Context) (*outcome.Mitigations, error) {
	var m outcome.Mitigations
	err := f.db.QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE status = 'candidate'),
		       count(*) FILTER (WHERE status = 'validated'),
		       count(*) FILTER (WHERE status = 'rejected')
		FROM harness.mitigations WHERE engagement_id = $1`, f.id).
		Scan(&m.Candidate, &m.Validated, &m.Rejected)
	if err != nil {
		return nil, fmt.Errorf("read engagement %d mitigations: %w", f.id, err)
	}
	if m.Candidate+m.Validated+m.Rejected == 0 {
		return nil, nil
	}
	return &m, nil
}

func (f *engagementFacts) Priorities(ctx context.Context) (map[string]int, error) {
	rows, err := f.db.Query(ctx, `
		SELECT latest.outcome, count(*)
		FROM (
			SELECT DISTINCT ON (finding_id) finding_id, outcome
			FROM harness.finding_priority
			ORDER BY finding_id, computed_at DESC, id DESC
		) latest
		JOIN harness.vulnerabilities v ON v.id = latest.finding_id
		WHERE v.engagement_id = $1
		GROUP BY latest.outcome`, f.id)
	if err != nil {
		return nil, fmt.Errorf("read engagement %d priorities: %w", f.id, err)
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var result string
		var n int
		if err := rows.Scan(&result, &n); err != nil {
			return nil, fmt.Errorf("scan engagement %d priorities: %w", f.id, err)
		}
		out[result] = n
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read engagement %d priorities: %w", f.id, err)
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}
