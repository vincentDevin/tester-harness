package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"tester-harness/internal/bench"

	"github.com/jackc/pgx/v5"
)

// errInvalidBenchmarkRun refuses a card that cannot be a reproducible result.
var errInvalidBenchmarkRun = errors.New("invalid benchmark run")

// BenchmarkRuns stores graded benchmark runs: one header row per run and one
// row per metric. A card is written once and read back as it was produced.
type BenchmarkRuns struct{ pool *Pool }

// NewBenchmarkRuns returns the store over pool, or nil without one.
func NewBenchmarkRuns(pool *Pool) *BenchmarkRuns {
	if pool == nil {
		return nil
	}
	return &BenchmarkRuns{pool: pool}
}

// BenchmarkRunWindow is when a run started and finished; a zero time is stored
// as absent.
type BenchmarkRunWindow struct {
	StartedAt  time.Time `json:"started_at,omitempty"`
	FinishedAt time.Time `json:"finished_at,omitempty"`
}

// BenchmarkRun is one stored score card with its row's timestamps.
type BenchmarkRun struct {
	ID         int64           `json:"id"`
	Card       bench.ScoreCard `json:"card"`
	StartedAt  *time.Time      `json:"started_at,omitempty"`
	FinishedAt *time.Time      `json:"finished_at,omitempty"`
	CreatedAt  time.Time       `json:"created_at"`
}

// BenchmarkFilter selects stored runs; an empty field does not filter.
type BenchmarkFilter struct {
	Target    string
	Partition string
	Archetype string
	Limit     int
}

const benchmarkRunColumns = `id, target, archetype, target_version, partition, mode, seed,
	max_tool_calls, max_seconds, engagement_id, methodology_version, scorer_version, in_play,
	matches, unmatched, started_at, finished_at, created_at`

// Create writes a card's header and every metric in one transaction and returns
// the run's id. A refused card or a failed write leaves no run and no metric.
func (s *BenchmarkRuns) Create(ctx context.Context, card bench.ScoreCard, window BenchmarkRunWindow) (int64, error) {
	if s == nil {
		return 0, errors.New("benchmark runs store: postgres not configured")
	}
	if err := validateBenchmarkCard(card); err != nil {
		return 0, err
	}
	inPlay := card.InPlay
	if inPlay == nil {
		inPlay = []string{}
	}
	matches, err := json.Marshal(card.Matches)
	if err != nil {
		return 0, fmt.Errorf("encode benchmark run matches: %w", err)
	}
	unmatched, err := json.Marshal(card.Unmatched)
	if err != nil {
		return 0, fmt.Errorf("encode benchmark run unmatched findings: %w", err)
	}

	toolCalls, seconds := costOf(card)

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("begin benchmark run: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var id int64
	err = tx.QueryRow(ctx, `
		INSERT INTO harness.benchmark_runs
			(target, archetype, target_version, partition, mode, seed, max_tool_calls, max_seconds,
			 engagement_id, methodology_version, scorer_version, tool_calls, duration_seconds,
			 in_play, matches, unmatched, started_at, finished_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULLIF($9::bigint, 0), $10, $11, $12, $13, $14, $15, $16, $17, $18)
		RETURNING id`,
		card.Target, card.Archetype, card.TargetVersion, card.Partition, card.Mode, card.Seed,
		card.Budget.MaxToolCalls, card.Budget.MaxSeconds, card.EngagementID, card.MethodologyVersion,
		card.ScorerVersion, toolCalls, seconds, inPlay, matches, unmatched,
		nullableTime(window.StartedAt), nullableTime(window.FinishedAt),
	).Scan(&id)
	if err != nil {
		return 0, fmt.Errorf("write benchmark run: %w", err)
	}

	for i, m := range card.Metrics {
		if _, err := tx.Exec(ctx, `
			INSERT INTO harness.benchmark_results
				(run_id, ordinal, metric, numerator, denominator, value, applicable, detail)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
			id, i, m.Key, m.Numerator, m.Denominator, m.Value, m.Applicable, m.Detail,
		); err != nil {
			return 0, fmt.Errorf("write benchmark run %d metric %q: %w", id, m.Key, err)
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("commit benchmark run: %w", err)
	}
	return id, nil
}

// costOf reads the card's cost metrics into the header's queryable columns.
// A card with no cost metric records zero.
func costOf(card bench.ScoreCard) (toolCalls, seconds int) {
	for _, m := range card.Metrics {
		switch m.Key {
		case "cost_tool_calls":
			toolCalls = m.Numerator
		case "cost_seconds":
			seconds = m.Numerator
		}
	}
	return toolCalls, seconds
}

// Get returns one stored run with its metrics in card order, or ErrNotFound.
func (s *BenchmarkRuns) Get(ctx context.Context, id int64) (BenchmarkRun, error) {
	if s == nil {
		return BenchmarkRun{}, errors.New("benchmark runs store: postgres not configured")
	}
	run, err := scanBenchmarkRun(s.pool.QueryRow(ctx,
		`SELECT `+benchmarkRunColumns+` FROM harness.benchmark_runs WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return BenchmarkRun{}, fmt.Errorf("benchmark run %d %w", id, ErrNotFound)
	}
	if err != nil {
		return BenchmarkRun{}, fmt.Errorf("read benchmark run %d: %w", id, err)
	}
	metrics, err := s.metricsFor(ctx, []int64{id})
	if err != nil {
		return BenchmarkRun{}, err
	}
	run.Card.Metrics = metrics[id]
	if run.Card.Metrics == nil {
		run.Card.Metrics = []bench.Metric{}
	}
	return run, nil
}

// List returns stored runs newest first, filtered on the non-empty fields. A
// limit of 0 or less returns 50; it never returns more than 200.
func (s *BenchmarkRuns) List(ctx context.Context, f BenchmarkFilter) ([]BenchmarkRun, error) {
	if s == nil {
		return nil, errors.New("benchmark runs store: postgres not configured")
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	runs, err := collect(ctx, s.pool, "list benchmark runs", scanBenchmarkRun, `
		SELECT `+benchmarkRunColumns+`
		FROM harness.benchmark_runs
		WHERE ($1 = '' OR target = $1) AND ($2 = '' OR partition = $2) AND ($3 = '' OR archetype = $3)
		ORDER BY created_at DESC, id DESC
		LIMIT $4`, f.Target, f.Partition, f.Archetype, limit)
	if err != nil {
		return nil, err
	}
	ids := make([]int64, len(runs))
	for i, run := range runs {
		ids[i] = run.ID
	}
	metrics, err := s.metricsFor(ctx, ids)
	if err != nil {
		return nil, err
	}
	for i := range runs {
		runs[i].Card.Metrics = metrics[runs[i].ID]
		if runs[i].Card.Metrics == nil {
			runs[i].Card.Metrics = []bench.Metric{}
		}
	}
	return runs, nil
}

// benchmarkMetricRow is one stored metric with the run it belongs to.
type benchmarkMetricRow struct {
	runID  int64
	metric bench.Metric
}

// metricsFor reads the metric rows of the given runs, folded by run and in card
// order.
func (s *BenchmarkRuns) metricsFor(ctx context.Context, ids []int64) (map[int64][]bench.Metric, error) {
	out := make(map[int64][]bench.Metric, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := collect(ctx, s.pool, "read benchmark metrics", func(row pgx.Row) (benchmarkMetricRow, error) {
		var x benchmarkMetricRow
		err := row.Scan(&x.runID, &x.metric.Key, &x.metric.Numerator, &x.metric.Denominator,
			&x.metric.Value, &x.metric.Applicable, &x.metric.Detail)
		return x, err
	}, `
		SELECT run_id, metric, numerator, denominator, value, applicable, detail
		FROM harness.benchmark_results
		WHERE run_id = ANY($1)
		ORDER BY run_id, ordinal`, ids)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		out[row.runID] = append(out[row.runID], row.metric)
	}
	return out, nil
}

// validateBenchmarkCard refuses a card that would store an unreadable result.
func validateBenchmarkCard(card bench.ScoreCard) error {
	if strings.TrimSpace(card.Target) == "" {
		return fmt.Errorf("%w: target is required", errInvalidBenchmarkRun)
	}
	if strings.TrimSpace(card.ScorerVersion) == "" {
		return fmt.Errorf("%w: scorer version is required", errInvalidBenchmarkRun)
	}
	if len(card.Metrics) == 0 {
		return fmt.Errorf("%w: a score card needs at least one metric", errInvalidBenchmarkRun)
	}
	seen := make(map[string]bool, len(card.Metrics))
	for _, m := range card.Metrics {
		if seen[m.Key] {
			return fmt.Errorf("%w: duplicate metric key %q", errInvalidBenchmarkRun, m.Key)
		}
		seen[m.Key] = true
		if m.Numerator < 0 || m.Denominator < 0 {
			return fmt.Errorf("%w: metric %q has a negative count", errInvalidBenchmarkRun, m.Key)
		}
	}
	return nil
}

// scanBenchmarkRun reads one run's header; its metrics are read separately.
func scanBenchmarkRun(row pgx.Row) (BenchmarkRun, error) {
	var (
		run          BenchmarkRun
		engagementID *int64
		matches      []byte
		unmatched    []byte
	)
	err := row.Scan(
		&run.ID, &run.Card.Target, &run.Card.Archetype, &run.Card.TargetVersion,
		&run.Card.Partition, &run.Card.Mode, &run.Card.Seed,
		&run.Card.Budget.MaxToolCalls, &run.Card.Budget.MaxSeconds, &engagementID,
		&run.Card.MethodologyVersion, &run.Card.ScorerVersion, &run.Card.InPlay,
		&matches, &unmatched, &run.StartedAt, &run.FinishedAt, &run.CreatedAt,
	)
	if err != nil {
		return BenchmarkRun{}, err
	}
	if engagementID != nil {
		run.Card.EngagementID = *engagementID
	}
	if err := json.Unmarshal(matches, &run.Card.Matches); err != nil {
		return BenchmarkRun{}, fmt.Errorf("decode benchmark run %d matches: %w", run.ID, err)
	}
	if err := json.Unmarshal(unmatched, &run.Card.Unmatched); err != nil {
		return BenchmarkRun{}, fmt.Errorf("decode benchmark run %d unmatched findings: %w", run.ID, err)
	}
	return run, nil
}

// nullableTime returns t, or nil when t is the zero time, so an absent window
// is stored as NULL.
func nullableTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}
