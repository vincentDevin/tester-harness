package postgres

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

type ActivitySummary struct {
	Enabled              bool    `json:"enabled"`
	TokenSpendCentsToday int64   `json:"token_spend_cents_today"`
	LLMCallsToday        int64   `json:"llm_calls_today"`
	TotalTokensToday     int64   `json:"total_tokens_today"`
	ToolCallsToday       int64   `json:"tool_calls_today"`
	ToolCallsFailedToday int64   `json:"tool_calls_failed_today"`
	SuccessRatePct       float64 `json:"success_rate_pct"`
	CallsPerMin          int64   `json:"calls_per_min"`
	FindingsToday        int64   `json:"findings_today"`
	ActiveConnections    int     `json:"active_connections"`
	ToolCallsSeries      []int64 `json:"tool_calls_series"`
	TokenSpendSeries     []int64 `json:"token_spend_series"`
}

const (
	toolCallsSeriesBuckets  = 30
	tokenSpendSeriesBuckets = 24
)

func (s *ActivityEvents) Summary(ctx context.Context, loc *time.Location) (*ActivitySummary, error) {
	if s == nil {
		return nil, fmt.Errorf("activity events store: postgres not configured")
	}
	if loc == nil {
		loc = time.UTC
	}
	out := &ActivitySummary{Enabled: true}

	nowL := time.Now().In(loc)
	y, m, d := nowL.Date()
	todayStart := time.Date(y, m, d, 0, 0, 0, 0, loc)

	if err := s.pool.QueryRow(ctx, `
		SELECT
			COALESCE(SUM((payload->>'cost_cents')::bigint), 0),
			COUNT(*),
			COALESCE(SUM((payload->>'total_tokens')::bigint), 0)
		FROM harness.activity_events
		WHERE event_type = 'llm_call' AND created_at >= $1::timestamptz
	`, todayStart).Scan(&out.TokenSpendCentsToday, &out.LLMCallsToday, &out.TotalTokensToday); err != nil {
		return nil, fmt.Errorf("summary llm aggregates: %w", err)
	}

	var completed, failed int64
	if err := s.pool.QueryRow(ctx, `
		SELECT
			COUNT(*) FILTER (WHERE event_type = 'tool_call' AND status = 'completed'),
			COUNT(*) FILTER (WHERE event_type = 'tool_call' AND status = 'failed'),
			COUNT(*) FILTER (WHERE event_type = 'vulnerability_recorded')
		FROM harness.activity_events
		WHERE created_at >= $1::timestamptz
	`, todayStart).Scan(&completed, &failed, &out.FindingsToday); err != nil {
		return nil, fmt.Errorf("summary tool/finding aggregates: %w", err)
	}
	out.ToolCallsToday = completed + failed
	out.ToolCallsFailedToday = failed
	if out.ToolCallsToday > 0 {
		out.SuccessRatePct = float64(completed) / float64(out.ToolCallsToday) * 100
	}

	if err := s.pool.QueryRow(ctx, `
		SELECT COUNT(*)
		FROM harness.activity_events
		WHERE event_type = 'tool_call' AND status IN ('completed', 'failed')
		  AND created_at >= now() - interval '60 seconds'
	`).Scan(&out.CallsPerMin); err != nil {
		return nil, fmt.Errorf("summary calls/min: %w", err)
	}

	series, err := s.bucketSeries(ctx, `
		SELECT gs.bucket, COALESCE(c.v, 0)
		FROM generate_series(
			date_trunc('minute', now()) - ($1::int - 1) * interval '1 minute',
			date_trunc('minute', now()),
			interval '1 minute'
		) AS gs(bucket)
		LEFT JOIN (
			SELECT date_trunc('minute', created_at) AS bucket, COUNT(*) AS v
			FROM harness.activity_events
			WHERE event_type = 'tool_call' AND status IN ('completed', 'failed')
			  AND created_at >= date_trunc('minute', now()) - ($1::int - 1) * interval '1 minute'
			GROUP BY 1
		) c ON c.bucket = gs.bucket
		ORDER BY gs.bucket
	`, toolCallsSeriesBuckets)
	if err != nil {
		return nil, fmt.Errorf("summary tool_calls series: %w", err)
	}
	out.ToolCallsSeries = series

	spend, err := s.bucketSeries(ctx, `
		SELECT gs.bucket, COALESCE(c.v, 0)
		FROM generate_series(
			date_trunc('hour', now()) - ($1::int - 1) * interval '1 hour',
			date_trunc('hour', now()),
			interval '1 hour'
		) AS gs(bucket)
		LEFT JOIN (
			SELECT date_trunc('hour', created_at) AS bucket,
			       COALESCE(SUM((payload->>'cost_cents')::bigint), 0) AS v
			FROM harness.activity_events
			WHERE event_type = 'llm_call'
			  AND created_at >= date_trunc('hour', now()) - ($1::int - 1) * interval '1 hour'
			GROUP BY 1
		) c ON c.bucket = gs.bucket
		ORDER BY gs.bucket
	`, tokenSpendSeriesBuckets)
	if err != nil {
		return nil, fmt.Errorf("summary token_spend series: %w", err)
	}
	out.TokenSpendSeries = spend

	return out, nil
}

func (s *ActivityEvents) CountByType(ctx context.Context) (map[string]int64, error) {
	if s == nil {
		return nil, fmt.Errorf("activity events store: postgres not configured")
	}
	rows, err := s.pool.Query(ctx, `
		SELECT event_type, COUNT(*)
		FROM harness.activity_events
		GROUP BY event_type
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[string]int64)
	for rows.Next() {
		var t string
		var n int64
		if err := rows.Scan(&t, &n); err != nil {
			return nil, err
		}
		out[t] = n
	}
	return out, rows.Err()
}

func (s *ActivityEvents) bucketSeries(ctx context.Context, q string, buckets int) ([]int64, error) {
	return collect(ctx, s.pool, "activity bucket series", func(r pgx.Row) (int64, error) {
		var bucket time.Time
		var v int64
		err := r.Scan(&bucket, &v)
		return v, err
	}, q, buckets)
}
