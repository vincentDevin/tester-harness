package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"tester-harness/internal/bench"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/testkit/pgtest"
)

// benchmarkCatalogue writes a two-archetype target whose ground truth holds one
// sqli finding, and returns its directory.
func benchmarkCatalogue(t *testing.T, partition string) string {
	t.Helper()
	dir := t.TempDir()
	target := filepath.Join(dir, "web")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(target, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("target.yaml", `name: web
tier: vm
partition: `+partition+`
service: demo
description: a web target
techniques: [T1190]
archetypes:
  vulnerable:
    port: 8080
    ground_truth: gt.vulnerable.yaml
  hardened:
    port: 8080
    ground_truth: gt.hardened.yaml
`)
	write("gt.vulnerable.yaml", `findings:
  - id: sqli-login
    class: sqli
    asset: app.example.com
    severity: high
    attck: T1190
`)
	write("gt.hardened.yaml", "findings: []\n")
	return dir
}

// recall renders the card's recall metric as numerator/denominator.
func recall(card bench.ScoreCard) string {
	for _, m := range card.Metrics {
		if m.Key == "recall" {
			return strconv.Itoa(m.Numerator) + "/" + strconv.Itoa(m.Denominator)
		}
	}
	return "missing"
}

func TestBenchmarkRoutes(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	t.Cleanup(pool.Close)

	engagements := pgdb.NewEngagements(pool)
	engagements.SetTargets(pgdb.NewTargets(pool))
	h := New(Deps{
		Engagements:    engagements,
		Benchmarks:     pgdb.NewBenchmarkRuns(pool),
		BenchFacts:     pgdb.NewBenchmarkFacts(pool),
		BenchCatalogue: benchmarkCatalogue(t, "held_out"),
	}).Handler()

	eng, err := engagements.Start(ctx, pgdb.Engagement{Name: "bench-api", Target: "app.example.com"})
	if err != nil {
		t.Fatalf("start engagement: %v", err)
	}
	if _, _, err := engagements.RecordFinding(ctx, pgdb.RecordFindingInput{
		EngagementID: eng.ID, TargetID: eng.TargetID, Title: "Login SQL injection", Severity: "High",
		Fingerprint: "fp-bench-api", Status: "confirmed",
		Evidence: map[string]any{"vulnerability_type": "sqli", "target": "app.example.com"},
	}); err != nil {
		t.Fatalf("record finding: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO harness.tool_runs (engagement_id, tool_name, args, duration_ms)
		VALUES ($1, 'sqlmap', '{}'::jsonb, 2000)`, eng.ID); err != nil {
		t.Fatalf("insert tool run: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO harness.technique_observations
		(engagement_id, kind, ref_id, attck_technique_id, started_at) VALUES ($1, 'tool_run', 1, 'T1190', now())`, eng.ID); err != nil {
		t.Fatalf("insert observation: %v", err)
	}

	// The catalogue is listed.
	if rec := get(h, "/api/benchmarks/targets"); rec.Code != http.StatusOK {
		t.Fatalf("targets = %d: %s", rec.Code, rec.Body.String())
	}

	body := map[string]any{
		"target": "web", "archetype": "vulnerable", "engagement_id": eng.ID,
		"max_tool_calls": 10, "max_seconds": 60, "methodology_version": 1, "seed": 7,
	}
	rec := postJSON(t, h, "/api/benchmarks/score", body)
	if rec.Code != http.StatusCreated {
		t.Fatalf("score = %d: %s", rec.Code, rec.Body.String())
	}
	var run pgdb.BenchmarkRun
	if err := json.Unmarshal(rec.Body.Bytes(), &run); err != nil {
		t.Fatalf("decode run: %v", err)
	}
	if run.Card.Target != "web" || run.Card.Mode != "live" || run.Card.Partition != "held_out" {
		t.Errorf("card identity = %+v, want web/live/held_out", run.Card)
	}
	if got := recall(run.Card); got != "1/1" {
		t.Errorf("recall = %s, want 1/1", got)
	}
	id := run.ID

	// Runs list by target, and the run reads back.
	if rec := get(h, "/api/benchmarks/runs?target=web"); rec.Code != http.StatusOK {
		t.Errorf("runs = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := get(h, "/api/benchmarks/runs/"+strconv.FormatInt(id, 10)); rec.Code != http.StatusOK {
		t.Errorf("run = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := get(h, "/api/benchmarks/runs/999999"); rec.Code != http.StatusNotFound {
		t.Errorf("missing run = %d, want 404", rec.Code)
	}

	// A held-out vulnerable card at the current scorer is adoption evidence.
	adoption := get(h, "/api/benchmarks/runs/"+strconv.FormatInt(id, 10)+"/adoption")
	if adoption.Code != http.StatusOK {
		t.Fatalf("adoption = %d: %s", adoption.Code, adoption.Body.String())
	}
	var eligibility struct {
		Eligible bool   `json:"eligible"`
		Reason   string `json:"reason"`
	}
	if err := json.Unmarshal(adoption.Body.Bytes(), &eligibility); err != nil {
		t.Fatal(err)
	}
	if !eligibility.Eligible {
		t.Errorf("adoption = %+v, want eligible", eligibility)
	}

	// Comparing a card with itself is like-for-like and nothing is worse.
	cmp := postJSON(t, h, "/api/benchmarks/compare", map[string]any{"baseline_id": id, "candidate_id": id})
	if cmp.Code != http.StatusOK {
		t.Fatalf("compare = %d: %s", cmp.Code, cmp.Body.String())
	}
	var comparison struct {
		NonInferior bool `json:"non_inferior"`
	}
	if err := json.Unmarshal(cmp.Body.Bytes(), &comparison); err != nil {
		t.Fatal(err)
	}
	if !comparison.NonInferior {
		t.Error("comparing a card with itself must be non-inferior")
	}
}

// TestBenchmarkRouteRefusals pins the request errors: a malformed or partial
// input is refused before anything is stored.
func TestBenchmarkRouteRefusals(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	t.Cleanup(pool.Close)
	h := New(Deps{
		Benchmarks:     pgdb.NewBenchmarkRuns(pool),
		BenchFacts:     pgdb.NewBenchmarkFacts(pool),
		BenchCatalogue: benchmarkCatalogue(t, "dev"),
	}).Handler()

	for name, tc := range map[string]struct {
		body map[string]any
		want int
	}{
		"no engagement":      {map[string]any{"target": "web"}, http.StatusBadRequest},
		"bad archetype":      {map[string]any{"target": "web", "archetype": "sideways", "engagement_id": 1}, http.StatusBadRequest},
		"negative budget":    {map[string]any{"target": "web", "engagement_id": 1, "max_tool_calls": -1}, http.StatusBadRequest},
		"unknown target":     {map[string]any{"target": "nope", "engagement_id": 1}, http.StatusNotFound},
		"unknown engagement": {map[string]any{"target": "web", "engagement_id": 999999}, http.StatusNotFound},
	} {
		t.Run(name, func(t *testing.T) {
			if rec := postJSON(t, h, "/api/benchmarks/score", tc.body); rec.Code != tc.want {
				t.Errorf("score = %d, want %d: %s", rec.Code, tc.want, rec.Body.String())
			}
		})
	}

	// A body the decoder rejects, and a compare that names no runs.
	raw := httptest.NewRecorder()
	h.ServeHTTP(raw, httptest.NewRequest(http.MethodPost, "/api/benchmarks/score", strings.NewReader("{")))
	if raw.Code != http.StatusBadRequest {
		t.Errorf("malformed score = %d, want 400", raw.Code)
	}
	if rec := postJSON(t, h, "/api/benchmarks/compare", map[string]any{}); rec.Code != http.StatusBadRequest {
		t.Errorf("compare without ids = %d, want 400", rec.Code)
	}
	if rec := postJSON(t, h, "/api/benchmarks/compare", map[string]any{"baseline_id": 404, "candidate_id": 405}); rec.Code != http.StatusNotFound {
		t.Errorf("compare missing baseline = %d, want 404", rec.Code)
	}

	// Without Postgres the write and read surfaces refuse rather than panic.
	noDB := New(Deps{BenchCatalogue: benchmarkCatalogue(t, "dev")}).Handler()
	if rec := postJSON(t, noDB, "/api/benchmarks/score", map[string]any{"target": "web", "engagement_id": 1}); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("score without postgres = %d, want 503", rec.Code)
	}
	if rec := get(noDB, "/api/benchmarks/runs"); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("runs without postgres = %d, want 503", rec.Code)
	}
	if rec := get(noDB, "/api/benchmarks/runs/1"); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("run without postgres = %d, want 503", rec.Code)
	}
	if rec := get(noDB, "/api/benchmarks/runs/1/adoption"); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("adoption without postgres = %d, want 503", rec.Code)
	}
}

// TestBenchmarkTargetsUnavailable pins the catalogue-read failure as 503.
func TestBenchmarkTargetsUnavailable(t *testing.T) {
	t.Parallel()
	h := New(Deps{BenchCatalogue: filepath.Join(t.TempDir(), "missing")}).Handler()
	if rec := get(h, "/api/benchmarks/targets"); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("targets = %d, want 503: %s", rec.Code, rec.Body.String())
	}
}
