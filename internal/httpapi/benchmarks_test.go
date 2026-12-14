package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"tester-harness/internal/bench"
	pgdb "tester-harness/internal/database/postgres"
)

// stubBenchRuns is a score-card store whose every operation can be told to
// fail, so the handlers' error paths are exercised without a database fault.
type stubBenchRuns struct {
	created   []bench.ScoreCard
	byID      map[int64]pgdb.BenchmarkRun
	list      []pgdb.BenchmarkRun
	createErr error
	getErr    error
	// getErrAt returns getErr only for that id, so one side of a compare can
	// fail while the other reads.
	getErrAt int64
	listErr  error
}

func (s *stubBenchRuns) Create(_ context.Context, card bench.ScoreCard, _ pgdb.BenchmarkRunWindow) (int64, error) {
	if s.createErr != nil {
		return 0, s.createErr
	}
	s.created = append(s.created, card)
	id := int64(len(s.created))
	if s.byID == nil {
		s.byID = map[int64]pgdb.BenchmarkRun{}
	}
	s.byID[id] = pgdb.BenchmarkRun{ID: id, Card: card}
	return id, nil
}

func (s *stubBenchRuns) Get(_ context.Context, id int64) (pgdb.BenchmarkRun, error) {
	if s.getErr != nil && (s.getErrAt == 0 || s.getErrAt == id) {
		return pgdb.BenchmarkRun{}, s.getErr
	}
	run, ok := s.byID[id]
	if !ok {
		return pgdb.BenchmarkRun{}, pgdb.ErrNotFound
	}
	return run, nil
}

func (s *stubBenchRuns) List(context.Context, pgdb.BenchmarkFilter) ([]pgdb.BenchmarkRun, error) {
	return s.list, s.listErr
}

// stubBenchFacts returns canned facts or a canned failure.
type stubBenchFacts struct {
	facts bench.Facts
	err   error
}

func (s *stubBenchFacts) Facts(context.Context, int64) (bench.Facts, error) {
	return s.facts, s.err
}

// oneArchetypeCatalogue writes a vm target with only the vulnerable archetype.
func oneArchetypeCatalogue(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	target := filepath.Join(dir, "one")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"target.yaml": `name: one
tier: vm
partition: dev
service: demo
techniques: [T1190]
archetypes:
  vulnerable:
    port: 8080
    ground_truth: gt.yaml
`,
		"gt.yaml": `findings:
  - id: sqli
    class: sqli
    asset: app.example.com
    severity: high
`,
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(target, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestBenchmarkStubPaths(t *testing.T) {
	t.Parallel()
	failing := &stubBenchRuns{getErr: errors.New("store down"), listErr: errors.New("store down")}
	h := New(Deps{
		Benchmarks:     failing,
		BenchFacts:     &stubBenchFacts{},
		BenchCatalogue: benchmarkCatalogue(t, "dev"),
	}).Handler()

	t.Run("targets default catalogue", func(t *testing.T) {
		noCatalogue := New(Deps{}).Handler()
		if rec := get(noCatalogue, "/api/benchmarks/targets"); rec.Code != http.StatusServiceUnavailable {
			t.Errorf("default catalogue = %d, want 503", rec.Code)
		}
	})

	t.Run("score default catalogue", func(t *testing.T) {
		noCatalogue := New(Deps{Benchmarks: failing, BenchFacts: &stubBenchFacts{}}).Handler()
		rec := postJSON(t, noCatalogue, "/api/benchmarks/score", map[string]any{"target": "web", "engagement_id": 1})
		if rec.Code != http.StatusServiceUnavailable {
			t.Errorf("default catalogue = %d, want 503", rec.Code)
		}
	})

	t.Run("score catalogue load fails", func(t *testing.T) {
		broken := New(Deps{
			Benchmarks: failing, BenchFacts: &stubBenchFacts{},
			BenchCatalogue: filepath.Join(t.TempDir(), "missing"),
		}).Handler()
		rec := postJSON(t, broken, "/api/benchmarks/score", map[string]any{"target": "web", "engagement_id": 1})
		if rec.Code != http.StatusServiceUnavailable {
			t.Errorf("score with a missing catalogue = %d, want 503", rec.Code)
		}
	})

	t.Run("score target lacks the archetype", func(t *testing.T) {
		one := New(Deps{
			Benchmarks: failing, BenchFacts: &stubBenchFacts{},
			BenchCatalogue: oneArchetypeCatalogue(t),
		}).Handler()
		rec := postJSON(t, one, "/api/benchmarks/score", map[string]any{
			"target": "one", "archetype": "hardened", "engagement_id": 1,
		})
		if rec.Code != http.StatusBadRequest {
			t.Errorf("missing archetype = %d, want 400: %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("score facts errors", func(t *testing.T) {
		for name, tc := range map[string]struct {
			err  error
			want int
		}{
			"missing engagement": {pgdb.ErrNotFound, http.StatusNotFound},
			"store failure":      {errors.New("boom"), http.StatusInternalServerError},
		} {
			t.Run(name, func(t *testing.T) {
				broken := New(Deps{
					Benchmarks: failing, BenchFacts: &stubBenchFacts{err: tc.err},
					BenchCatalogue: benchmarkCatalogue(t, "dev"),
				}).Handler()
				rec := postJSON(t, broken, "/api/benchmarks/score", map[string]any{"target": "web", "engagement_id": 1})
				if rec.Code != tc.want {
					t.Errorf("score = %d, want %d: %s", rec.Code, tc.want, rec.Body.String())
				}
			})
		}
	})

	t.Run("score refuses an unscorable run", func(t *testing.T) {
		unscorable := New(Deps{
			Benchmarks: failing, BenchFacts: &stubBenchFacts{},
			BenchCatalogue: benchmarkCatalogue(t, "dev"),
		}).Handler()
		rec := postJSON(t, unscorable, "/api/benchmarks/score", map[string]any{
			"target": "web", "engagement_id": 1, "asset_aliases": map[string]string{"x": ""},
		})
		if rec.Code != http.StatusUnprocessableEntity {
			t.Errorf("unscorable = %d, want 422: %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("score store failures", func(t *testing.T) {
		for name, tc := range map[string]*stubBenchRuns{
			"create": {createErr: errors.New("write failed")},
			"read":   {byID: map[int64]pgdb.BenchmarkRun{}, getErr: errors.New("read failed")},
		} {
			t.Run(name, func(t *testing.T) {
				store := tc
				broken := New(Deps{
					Benchmarks: store, BenchFacts: &stubBenchFacts{},
					BenchCatalogue: benchmarkCatalogue(t, "dev"),
				}).Handler()
				rec := postJSON(t, broken, "/api/benchmarks/score", map[string]any{"target": "web", "engagement_id": 1})
				if rec.Code != http.StatusInternalServerError {
					t.Errorf("score = %d, want 500: %s", rec.Code, rec.Body.String())
				}
			})
		}
	})

	t.Run("runs store failure", func(t *testing.T) {
		if rec := get(h, "/api/benchmarks/runs"); rec.Code != http.StatusInternalServerError {
			t.Errorf("runs = %d, want 500", rec.Code)
		}
	})

	t.Run("run bad id", func(t *testing.T) {
		if rec := get(h, "/api/benchmarks/runs/nope"); rec.Code != http.StatusBadRequest {
			t.Errorf("bad id = %d, want 400", rec.Code)
		}
	})

	t.Run("run store failure", func(t *testing.T) {
		if rec := get(h, "/api/benchmarks/runs/7"); rec.Code != http.StatusInternalServerError {
			t.Errorf("run = %d, want 500", rec.Code)
		}
	})

	t.Run("adoption", func(t *testing.T) {
		if rec := get(h, "/api/benchmarks/runs/nope/adoption"); rec.Code != http.StatusBadRequest {
			t.Errorf("bad id = %d, want 400", rec.Code)
		}
		if rec := get(h, "/api/benchmarks/runs/7/adoption"); rec.Code != http.StatusInternalServerError {
			t.Errorf("store failure = %d, want 500", rec.Code)
		}
		dev := &stubBenchRuns{byID: map[int64]pgdb.BenchmarkRun{1: {ID: 1, Card: bench.ScoreCard{Partition: "dev"}}}}
		ineligible := New(Deps{Benchmarks: dev}).Handler()
		rec := get(ineligible, "/api/benchmarks/runs/1/adoption")
		var body struct {
			Eligible bool   `json:"eligible"`
			Reason   string `json:"reason"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if body.Eligible || body.Reason == "" {
			t.Errorf("dev card = %+v, want ineligible with a reason", body)
		}
	})

	t.Run("compare request errors", func(t *testing.T) {
		raw := httptest.NewRecorder()
		h.ServeHTTP(raw, httptest.NewRequest(http.MethodPost, "/api/benchmarks/compare", strings.NewReader("{")))
		if raw.Code != http.StatusBadRequest {
			t.Errorf("malformed compare = %d, want 400", raw.Code)
		}
		noDB := New(Deps{}).Handler()
		if rec := postJSON(t, noDB, "/api/benchmarks/compare", map[string]any{"baseline_id": 1, "candidate_id": 2}); rec.Code != http.StatusServiceUnavailable {
			t.Errorf("compare without postgres = %d, want 503", rec.Code)
		}
	})

	t.Run("compare", func(t *testing.T) {
		if rec := get(h, "/api/benchmarks/runs/1/adoption"); rec.Code != http.StatusInternalServerError {
			t.Errorf("adoption store failure = %d, want 500", rec.Code)
		}
		if rec := postJSON(t, h, "/api/benchmarks/compare", map[string]any{"baseline_id": 1, "candidate_id": 2}); rec.Code != http.StatusInternalServerError {
			t.Errorf("compare store failure = %d, want 500", rec.Code)
		}
		one := &stubBenchRuns{byID: map[int64]pgdb.BenchmarkRun{1: {ID: 1, Card: bench.ScoreCard{Target: "a"}}}}
		missingCandidate := New(Deps{Benchmarks: one}).Handler()
		if rec := postJSON(t, missingCandidate, "/api/benchmarks/compare", map[string]any{"baseline_id": 1, "candidate_id": 2}); rec.Code != http.StatusNotFound {
			t.Errorf("missing candidate = %d, want 404", rec.Code)
		}
		mismatch := &stubBenchRuns{byID: map[int64]pgdb.BenchmarkRun{
			1: {ID: 1, Card: bench.ScoreCard{Target: "a", Partition: "dev"}},
			2: {ID: 2, Card: bench.ScoreCard{Target: "b", Partition: "dev"}},
		}}
		incomparable := New(Deps{Benchmarks: mismatch}).Handler()
		if rec := postJSON(t, incomparable, "/api/benchmarks/compare", map[string]any{"baseline_id": 1, "candidate_id": 2}); rec.Code != http.StatusUnprocessableEntity {
			t.Errorf("incomparable = %d, want 422", rec.Code)
		}
		candidateStoreFailure := &stubBenchRuns{
			byID:   map[int64]pgdb.BenchmarkRun{1: {ID: 1}},
			getErr: nil,
		}
		_ = candidateStoreFailure
	})
}

// TestBenchmarkScoreStoresTheCard pins the happy path against stubs: the card's
// identity comes from the target and the request, and the stored run is
// returned.
func TestBenchmarkScoreStoresTheCard(t *testing.T) {
	t.Parallel()
	store := &stubBenchRuns{}
	h := New(Deps{
		Benchmarks: store, BenchFacts: &stubBenchFacts{}, BenchCatalogue: benchmarkCatalogue(t, "held_out"),
	}).Handler()
	rec := postJSON(t, h, "/api/benchmarks/score", map[string]any{
		"target": "web", "engagement_id": 5, "seed": 3, "methodology_version": 2,
		"max_tool_calls": 4, "max_seconds": 5, "target_version": "9.9",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("score = %d: %s", rec.Code, rec.Body.String())
	}
	if len(store.created) != 1 {
		t.Fatalf("stored %d cards, want 1", len(store.created))
	}
	card := store.created[0]
	if card.Mode != bench.ModeLive || card.Seed != 3 || card.MethodologyVersion != 2 || card.TargetVersion != "9.9" {
		t.Errorf("card = %+v, want the request's identity", card)
	}
	if card.Budget.MaxToolCalls != 4 || card.Budget.MaxSeconds != 5 {
		t.Errorf("budget = %+v, want 4/5", card.Budget)
	}
}

// TestBenchmarkRunReads pins the list and single-read happy paths.
func TestBenchmarkRunReads(t *testing.T) {
	t.Parallel()
	card := bench.ScoreCard{Target: "web", Partition: bench.PartitionHeldOut, Archetype: bench.ArchetypeVulnerable,
		ScorerVersion: bench.ScorerVersion, EngagementID: 1, Metrics: []bench.Metric{{Key: "recall", Numerator: 1, Denominator: 1, Value: 1, Applicable: true}}}
	store := &stubBenchRuns{
		list: []pgdb.BenchmarkRun{{ID: 1, Card: card}},
		byID: map[int64]pgdb.BenchmarkRun{1: {ID: 1, Card: card}},
	}
	h := New(Deps{Benchmarks: store}).Handler()
	rec := get(h, "/api/benchmarks/runs?target=web&partition=held_out&archetype=vulnerable&limit=5")
	if rec.Code != http.StatusOK {
		t.Fatalf("runs = %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"runs"`) {
		t.Error("runs response has no runs")
	}
	if rec := get(h, "/api/benchmarks/runs/1"); rec.Code != http.StatusOK {
		t.Fatalf("run = %d: %s", rec.Code, rec.Body.String())
	}
	adoption := get(h, "/api/benchmarks/runs/1/adoption")
	var body struct {
		Eligible bool `json:"eligible"`
	}
	if err := json.Unmarshal(adoption.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if !body.Eligible {
		t.Errorf("eligible card = %+v, want eligible", body)
	}
	if rec := get(h, "/api/benchmarks/runs/"+strconv.Itoa(2)); rec.Code != http.StatusNotFound {
		t.Errorf("missing run = %d, want 404", rec.Code)
	}
}
