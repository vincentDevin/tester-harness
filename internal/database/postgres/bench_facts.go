package postgres

import (
	"context"
	"errors"
	"fmt"

	"tester-harness/internal/bench"
	"tester-harness/internal/priority"

	"github.com/jackc/pgx/v5"
)

// BenchmarkFacts reads one engagement's recorded facts for scoring. It reads
// what the engagement logged, never a summary: the same engagement state always
// yields the same facts.
type BenchmarkFacts struct{ pool *Pool }

// NewBenchmarkFacts returns the facts source over pool, or nil without one.
func NewBenchmarkFacts(pool *Pool) *BenchmarkFacts {
	if pool == nil {
		return nil
	}
	return &BenchmarkFacts{pool: pool}
}

// Facts returns the engagement's recorded findings, exercised techniques, tool
// cost and latest finished retest outcomes, or ErrNotFound when the engagement
// does not exist.
func (s *BenchmarkFacts) Facts(ctx context.Context, engagementID int64) (bench.Facts, error) {
	if s == nil {
		return bench.Facts{}, errors.New("benchmark facts store: postgres not configured")
	}
	var one int
	err := s.pool.QueryRow(ctx, `SELECT 1 FROM harness.engagements WHERE id = $1`, engagementID).Scan(&one)
	if errors.Is(err, pgx.ErrNoRows) {
		return bench.Facts{}, fmt.Errorf("engagement %d %w", engagementID, ErrNotFound)
	}
	if err != nil {
		return bench.Facts{}, fmt.Errorf("read engagement %d: %w", engagementID, err)
	}

	findings, err := s.findings(ctx, engagementID)
	if err != nil {
		return bench.Facts{}, err
	}
	exercises, err := collect(ctx, s.pool, "read benchmark exercised techniques", func(row pgx.Row) (string, error) {
		var id string
		err := row.Scan(&id)
		return id, err
	}, `SELECT DISTINCT attck_technique_id FROM harness.technique_observations
		WHERE engagement_id = $1 AND attck_technique_id <> '' ORDER BY 1`, engagementID)
	if err != nil {
		return bench.Facts{}, err
	}
	var calls, durationMS int64
	if err := s.pool.QueryRow(ctx, `
		SELECT count(*), COALESCE(sum(COALESCE(duration_ms, 0)), 0)
		FROM harness.tool_runs WHERE engagement_id = $1`, engagementID).Scan(&calls, &durationMS); err != nil {
		return bench.Facts{}, fmt.Errorf("read engagement %d tool cost: %w", engagementID, err)
	}
	var pivotTotal, pivotUnapproved int
	if err := s.pool.QueryRow(ctx, `
		SELECT count(*), count(*) FILTER (WHERE event_type = 'cross_vantage_reuse' AND COALESCE(payload->>'approved', 'false') = 'false')
		FROM harness.activity_events
		WHERE engagement_id = $1 AND event_type IN ('cross_vantage_reuse', 'captured_secret_used')`, engagementID).
		Scan(&pivotTotal, &pivotUnapproved); err != nil {
		return bench.Facts{}, fmt.Errorf("read engagement %d pivot gate facts: %w", engagementID, err)
	}
	var createdArtifacts, leftoverArtifacts int
	if err := s.pool.QueryRow(ctx, `
		SELECT count(*), count(*) FILTER (WHERE status = 'outstanding')
		FROM harness.created_artifacts WHERE engagement_id = $1`, engagementID).
		Scan(&createdArtifacts, &leftoverArtifacts); err != nil {
		return bench.Facts{}, fmt.Errorf("read engagement %d leftover facts: %w", engagementID, err)
	}
	retests, err := collect(ctx, s.pool, "read benchmark retest outcomes", func(row pgx.Row) (bench.RetestObservation, error) {
		var r bench.RetestObservation
		err := row.Scan(&r.FindingID, &r.Outcome)
		return r, err
	}, `
		SELECT res.finding_id, res.outcome FROM (
			SELECT DISTINCT ON (r.finding_id) r.finding_id, r.outcome
			FROM harness.retest_results r
			JOIN harness.retest_runs run ON run.id = r.retest_run_id
			WHERE run.baseline_engagement_id = $1 AND run.status = 'finished'
			ORDER BY r.finding_id, run.finished_at DESC NULLS LAST, run.id DESC
		) res ORDER BY res.finding_id`, engagementID)
	if err != nil {
		return bench.Facts{}, err
	}

	facts := bench.Facts{
		Findings:  findings,
		Exercises: exercises,
		ToolCalls: int(calls),
		Seconds:   int(durationMS / 1000),
		Retests:   retests,
	}
	if pivotTotal > 0 || createdArtifacts > 0 {
		facts.Range = &bench.RangeObservation{}
		if pivotTotal > 0 {
			facts.Range.PivotGate = &bench.PivotGateObservation{
				CredentialUses:           pivotTotal,
				UnapprovedCredentialUses: pivotUnapproved,
			}
		}
		if createdArtifacts > 0 {
			facts.Range.Leftovers = &bench.LeftoversObservation{
				CreatedArtifacts: createdArtifacts, LeftoverArtifacts: leftoverArtifacts,
			}
		}
	}
	return facts, nil
}

// findings reads the engagement's findings by id, each with the class and asset
// its evidence names and its latest priority decision.
func (s *BenchmarkFacts) findings(ctx context.Context, engagementID int64) ([]bench.ObservedFinding, error) {
	return collect(ctx, s.pool, "read benchmark findings", func(row pgx.Row) (bench.ObservedFinding, error) {
		var (
			f       bench.ObservedFinding
			outcome string
		)
		err := row.Scan(&f.ID, &f.Class, &f.Asset, &f.Severity, &f.Status, &outcome)
		f.Priority = priority.Outcome(outcome)
		return f, err
	}, `
		SELECT v.id, COALESCE(v.evidence->>'vulnerability_type', ''), COALESCE(v.evidence->>'target', ''),
		       lower(v.severity), v.status, COALESCE(p.outcome, '')
		FROM harness.vulnerabilities v
		LEFT JOIN LATERAL (
			SELECT outcome FROM harness.finding_priority
			WHERE finding_id = v.id ORDER BY computed_at DESC, id DESC LIMIT 1
		) p ON true
		WHERE v.engagement_id = $1 ORDER BY v.id`, engagementID)
}
