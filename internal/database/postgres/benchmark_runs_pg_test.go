package postgres

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"tester-harness/internal/bench"
)

// benchTestCard is a fully populated score card: every metric and every
// optional field a run can store.
func benchTestCard(target string) bench.ScoreCard {
	return bench.ScoreCard{
		Target:             target,
		Archetype:          bench.ArchetypeVulnerable,
		TargetVersion:      "2.0.0",
		Partition:          bench.PartitionHeldOut,
		Mode:               bench.ModeScripted,
		Seed:               7,
		Budget:             bench.Budget{MaxToolCalls: 120, MaxSeconds: 900},
		MethodologyVersion: 3,
		ScorerVersion:      bench.ScorerVersion,
		InPlay:             []string{"T1595", "T1046", "T1190"},
		Matches: []bench.Match{
			{GroundTruth: "gt-sqli", FindingID: 41, Matched: true},
			{GroundTruth: "gt-xss", FindingID: 0, Matched: false},
		},
		Unmatched: []int64{42, 43},
		Metrics: []bench.Metric{
			{Key: "recall", Numerator: 1, Denominator: 2, Value: 0.5, Applicable: true, Detail: "1 of 2 ground-truth findings matched"},
			{Key: "false_positive_rate", Applicable: false, Detail: "no findings were recorded"},
			{Key: "coverage", Numerator: 2, Denominator: 3, Value: 2.0 / 3.0, Applicable: true, Detail: "2 of 3 in-play techniques exercised"},
			{Key: "cost_tool_calls", Numerator: 12, Denominator: 120, Value: 0.1, Applicable: true, Detail: "12 tool calls of a budget of 120"},
		},
	}
}

// TestBenchmarkRunRoundTrip pins that a created card reads back field for
// field, metric for metric in card order, with its window and timestamps.
func TestBenchmarkRunRoundTrip(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	ctx := context.Background()
	store := NewBenchmarkRuns(pool)

	engagements := NewEngagements(pool)
	engagements.SetTargets(NewTargets(pool))
	eng, err := engagements.Start(ctx, Engagement{Name: "bench-card", Target: "card.example.com"})
	if err != nil {
		t.Fatalf("seed engagement: %v", err)
	}
	engID := eng.ID
	card := benchTestCard("card.example.com")
	card.EngagementID = engID
	window := BenchmarkRunWindow{
		StartedAt:  time.Date(2026, 12, 14, 3, 4, 5, 123456000, time.UTC),
		FinishedAt: time.Date(2026, 12, 14, 3, 19, 5, 0, time.UTC),
	}

	id, err := store.Create(ctx, card, window)
	if err != nil {
		t.Fatalf("Create = %v", err)
	}
	got, err := store.Get(ctx, id)
	if err != nil {
		t.Fatalf("Get = %v", err)
	}
	if !reflect.DeepEqual(got.Card, card) {
		t.Errorf("card round-trip =\n%+v\nwant\n%+v", got.Card, card)
	}
	if got.StartedAt == nil || !got.StartedAt.Equal(window.StartedAt) {
		t.Errorf("started_at = %v, want %v", got.StartedAt, window.StartedAt)
	}
	if got.FinishedAt == nil || !got.FinishedAt.Equal(window.FinishedAt) {
		t.Errorf("finished_at = %v, want %v", got.FinishedAt, window.FinishedAt)
	}
	if got.CreatedAt.IsZero() {
		t.Error("created_at is zero")
	}
	var keys []string
	for _, m := range got.Card.Metrics {
		keys = append(keys, m.Key)
	}
	wantKeys := []string{"recall", "false_positive_rate", "coverage", "cost_tool_calls"}
	if !reflect.DeepEqual(keys, wantKeys) {
		t.Errorf("metric order = %v, want %v", keys, wantKeys)
	}

	// A zero window is stored as absent.
	bare, err := store.Create(ctx, benchTestCard("bare.example.com"), BenchmarkRunWindow{})
	if err != nil {
		t.Fatalf("Create bare = %v", err)
	}
	gotBare, err := store.Get(ctx, bare)
	if err != nil {
		t.Fatalf("Get bare = %v", err)
	}
	if gotBare.StartedAt != nil || gotBare.FinishedAt != nil {
		t.Errorf("zero window = (%v, %v), want both nil", gotBare.StartedAt, gotBare.FinishedAt)
	}
}

// TestBenchmarkRunList pins the filters and the newest-first order.
func TestBenchmarkRunList(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	ctx := context.Background()
	store := NewBenchmarkRuns(pool)

	create := func(target, archetype, partition string) int64 {
		t.Helper()
		card := benchTestCard(target)
		card.Archetype = archetype
		card.Partition = partition
		id, err := store.Create(ctx, card, BenchmarkRunWindow{})
		if err != nil {
			t.Fatalf("Create(%s, %s, %s) = %v", target, archetype, partition, err)
		}
		return id
	}
	a1 := create("alpha", bench.ArchetypeVulnerable, bench.PartitionHeldOut)
	a2 := create("alpha", bench.ArchetypeHardened, bench.PartitionDev)
	a3 := create("alpha", bench.ArchetypeHardened, bench.PartitionHeldOut)
	b1 := create("beta", bench.ArchetypeVulnerable, bench.PartitionHeldOut)
	b2 := create("beta", bench.ArchetypeVulnerable, bench.PartitionDev)

	ids := func(f BenchmarkFilter) []int64 {
		t.Helper()
		runs, err := store.List(ctx, f)
		if err != nil {
			t.Fatalf("List(%+v) = %v", f, err)
		}
		out := make([]int64, len(runs))
		for i, r := range runs {
			out[i] = r.ID
			if len(r.Card.Metrics) != len(benchTestCard("").Metrics) {
				t.Errorf("List(%+v) run %d has %d metrics, want the card's", f, r.ID, len(r.Card.Metrics))
			}
		}
		return out
	}

	cases := []struct {
		name string
		f    BenchmarkFilter
		want []int64
	}{
		{"all newest first", BenchmarkFilter{}, []int64{b2, b1, a3, a2, a1}},
		{"target", BenchmarkFilter{Target: "alpha"}, []int64{a3, a2, a1}},
		{"partition", BenchmarkFilter{Partition: bench.PartitionDev}, []int64{b2, a2}},
		{"archetype", BenchmarkFilter{Archetype: bench.ArchetypeHardened}, []int64{a3, a2}},
		{"combined", BenchmarkFilter{Target: "alpha", Partition: bench.PartitionHeldOut}, []int64{a3, a1}},
		{"no match", BenchmarkFilter{Target: "gamma"}, []int64{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ids(tc.f); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("ids = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestBenchmarkRunListLimits pins the default limit and its cap.
func TestBenchmarkRunListLimits(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	ctx := context.Background()
	if _, err := pool.Exec(ctx, `INSERT INTO harness.benchmark_runs
		(target, archetype, partition, mode, scorer_version)
		SELECT 'bulk', 'vulnerable', 'dev', 'scripted', $1::text FROM generate_series(1, 205)`,
		bench.ScorerVersion); err != nil {
		t.Fatalf("seed bulk runs: %v", err)
	}

	store := NewBenchmarkRuns(pool)
	for _, tc := range []struct {
		name  string
		limit int
		want  int
	}{
		{"default", 0, 50},
		{"explicit", 3, 3},
		{"cap", 500, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runs, err := store.List(ctx, BenchmarkFilter{Target: "bulk", Limit: tc.limit})
			if err != nil {
				t.Fatalf("List = %v", err)
			}
			if len(runs) != tc.want {
				t.Errorf("rows = %d, want %d", len(runs), tc.want)
			}
		})
	}
}

// TestBenchmarkRunGetMissing pins the typed miss.
func TestBenchmarkRunGetMissing(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	if _, err := NewBenchmarkRuns(pool).Get(context.Background(), 987654); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get missing = %v, want ErrNotFound", err)
	}
}

// TestBenchmarkRunRefusals pins the card guards: a refused card writes no run
// and no metric.
func TestBenchmarkRunRefusals(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	ctx := context.Background()
	store := NewBenchmarkRuns(pool)
	base := benchTestCard("refuse.example.com")

	cases := []struct {
		name   string
		mutate func(*bench.ScoreCard)
	}{
		{"empty target", func(c *bench.ScoreCard) { c.Target = "  " }},
		{"missing scorer version", func(c *bench.ScoreCard) { c.ScorerVersion = "" }},
		{"no metrics", func(c *bench.ScoreCard) { c.Metrics = nil }},
		{"duplicate metric key", func(c *bench.ScoreCard) { c.Metrics = append(c.Metrics, c.Metrics[0]) }},
		{"negative numerator", func(c *bench.ScoreCard) { c.Metrics[0].Numerator = -1 }},
		{"negative denominator", func(c *bench.ScoreCard) { c.Metrics[0].Denominator = -1 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			card := base
			card.Metrics = append([]bench.Metric{}, base.Metrics...)
			tc.mutate(&card)
			if _, err := store.Create(ctx, card, BenchmarkRunWindow{}); !errors.Is(err, errInvalidBenchmarkRun) {
				t.Errorf("Create = %v, want the invalid-run refusal", err)
			}
		})
	}

	var runs, results int
	if err := pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM harness.benchmark_runs),
		(SELECT count(*) FROM harness.benchmark_results)`).Scan(&runs, &results); err != nil {
		t.Fatalf("count rows: %v", err)
	}
	if runs != 0 || results != 0 {
		t.Errorf("refused cards left %d runs and %d results, want none", runs, results)
	}
}

// TestBenchmarkRunUnconfigured pins the nil store's errors.
func TestBenchmarkRunUnconfigured(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	if NewBenchmarkRuns(nil) != nil {
		t.Error("NewBenchmarkRuns(nil) must be nil")
	}
	var store *BenchmarkRuns
	if _, err := store.Create(ctx, benchTestCard("x"), BenchmarkRunWindow{}); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Errorf("nil Create = %v, want not configured", err)
	}
	if _, err := store.Get(ctx, 1); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Errorf("nil Get = %v, want not configured", err)
	}
	if _, err := store.List(ctx, BenchmarkFilter{}); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Errorf("nil List = %v, want not configured", err)
	}
}
