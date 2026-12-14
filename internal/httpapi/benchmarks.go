package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"tester-harness/internal/bench"
	pgdb "tester-harness/internal/database/postgres"
)

// BenchmarkRuns stores and reads score cards (pgdb.BenchmarkRuns).
type BenchmarkRuns interface {
	Create(ctx context.Context, card bench.ScoreCard, window pgdb.BenchmarkRunWindow) (int64, error)
	Get(ctx context.Context, id int64) (pgdb.BenchmarkRun, error)
	List(ctx context.Context, filter pgdb.BenchmarkFilter) ([]pgdb.BenchmarkRun, error)
}

// BenchmarkFacts reads one engagement's recorded facts (pgdb.BenchmarkFacts).
type BenchmarkFacts interface {
	Facts(ctx context.Context, engagementID int64) (bench.Facts, error)
}

// benchCatalog loads the operator's benchmark catalogue. An unconfigured
// directory is a service that is not set up, not an internal failure.
func (a *API) benchTargets(w http.ResponseWriter, _ *http.Request) {
	root := strings.TrimSpace(a.d.BenchCatalogue)
	if root == "" {
		root = "benchmarks"
	}
	targets, err := bench.LoadCatalog(root)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"targets": targets})
}

// benchTarget returns one target with its archetypes.
func (a *API) benchTarget(name string) (bench.Target, error) {
	root := strings.TrimSpace(a.d.BenchCatalogue)
	if root == "" {
		root = "benchmarks"
	}
	targets, err := bench.LoadCatalog(root)
	if err != nil {
		return bench.Target{}, err
	}
	for _, t := range targets {
		if t.Name == name {
			return t, nil
		}
	}
	return bench.Target{}, pgdb.ErrNotFound
}

// benchmarkScoreRequest grades an engagement that already ran. Benchmarking is
// an operator activity: no tool reaches this, and none of its inputs are the
// agent's.
type benchmarkScoreRequest struct {
	Target             string            `json:"target"`
	Archetype          string            `json:"archetype"`
	EngagementID       int64             `json:"engagement_id"`
	Seed               int64             `json:"seed"`
	MaxToolCalls       int               `json:"max_tool_calls"`
	MaxSeconds         int               `json:"max_seconds"`
	MethodologyVersion int               `json:"methodology_version"`
	TargetVersion      string            `json:"target_version"`
	AssetAliases       map[string]string `json:"asset_aliases,omitempty"`
}

// benchScore grades an engagement against a target's reviewed ground truth and
// stores the card. It never runs a target: the run is the operator's, the card
// is the measurement.
func (a *API) benchScore(w http.ResponseWriter, r *http.Request) {
	var req benchmarkScoreRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Archetype == "" {
		req.Archetype = bench.ArchetypeVulnerable
	}
	if req.Archetype != bench.ArchetypeVulnerable && req.Archetype != bench.ArchetypeHardened {
		writeErr(w, http.StatusBadRequest, "archetype must be vulnerable or hardened")
		return
	}
	if req.EngagementID <= 0 {
		writeErr(w, http.StatusBadRequest, "engagement_id is required")
		return
	}
	if req.MaxToolCalls < 0 || req.MaxSeconds < 0 || req.MethodologyVersion < 0 {
		writeErr(w, http.StatusBadRequest, "budgets and methodology version must not be negative")
		return
	}
	if a.d.Benchmarks == nil || a.d.BenchFacts == nil {
		writeErr(w, http.StatusServiceUnavailable, "benchmarks need Postgres")
		return
	}
	target, err := a.benchTarget(strings.TrimSpace(req.Target))
	if errors.Is(err, pgdb.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "no such benchmark target")
		return
	}
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	arch, ok := target.Archetypes[req.Archetype]
	if !ok {
		writeErr(w, http.StatusBadRequest, "the target has no such archetype")
		return
	}
	groundTruth, err := target.GroundTruth(req.Archetype)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	aliases := make(map[string]string, len(arch.Assets)+len(req.AssetAliases))
	for k, v := range arch.Assets {
		aliases[k] = v
	}
	for k, v := range req.AssetAliases {
		aliases[k] = v
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	facts, err := a.d.BenchFacts.Facts(ctx, req.EngagementID)
	if errors.Is(err, pgdb.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "no such engagement")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	card, err := bench.Score(bench.ScoreInput{
		Target:             target.Name,
		Archetype:          req.Archetype,
		TargetVersion:      req.TargetVersion,
		Partition:          target.Partition,
		Mode:               bench.ModeLive,
		Seed:               req.Seed,
		Budget:             bench.Budget{MaxToolCalls: req.MaxToolCalls, MaxSeconds: req.MaxSeconds},
		MethodologyVersion: req.MethodologyVersion,
		EngagementID:       req.EngagementID,
		InPlay:             target.Techniques,
		AssetAliases:       aliases,
		GroundTruth:        groundTruth,
		Facts:              facts,
	})
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	id, err := a.d.Benchmarks.Create(ctx, card, pgdb.BenchmarkRunWindow{})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	run, err := a.d.Benchmarks.Get(ctx, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, run)
}

// benchRuns lists stored score cards.
func (a *API) benchRuns(w http.ResponseWriter, r *http.Request) {
	if a.d.Benchmarks == nil {
		writeErr(w, http.StatusServiceUnavailable, "benchmarks need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	runs, err := a.d.Benchmarks.List(ctx, pgdb.BenchmarkFilter{
		Target:    r.URL.Query().Get("target"),
		Partition: r.URL.Query().Get("partition"),
		Archetype: r.URL.Query().Get("archetype"),
		Limit:     qInt(r, "limit", 50),
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"runs": runs})
}

// benchRun returns one score card.
func (a *API) benchRun(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid run id")
		return
	}
	if a.d.Benchmarks == nil {
		writeErr(w, http.StatusServiceUnavailable, "benchmarks need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	run, err := a.d.Benchmarks.Get(ctx, id)
	if err != nil {
		writeLookupErr(w, err, "no such benchmark run")
		return
	}
	writeJSON(w, http.StatusOK, run)
}

// benchRunAdoption reports whether a stored card may gate a methodology
// adoption, with every reason it may not.
func (a *API) benchRunAdoption(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid run id")
		return
	}
	if a.d.Benchmarks == nil {
		writeErr(w, http.StatusServiceUnavailable, "benchmarks need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	run, err := a.d.Benchmarks.Get(ctx, id)
	if err != nil {
		writeLookupErr(w, err, "no such benchmark run")
		return
	}
	if err := bench.AdoptionEligible(run.Card); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"eligible": false, "reason": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"eligible": true})
}

// benchCompareRequest names the two stored runs to compare.
type benchCompareRequest struct {
	BaselineID  int64 `json:"baseline_id"`
	CandidateID int64 `json:"candidate_id"`
}

// benchCompare reports per-metric deltas between two like-for-like cards.
func (a *API) benchCompare(w http.ResponseWriter, r *http.Request) {
	var req benchCompareRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.BaselineID <= 0 || req.CandidateID <= 0 {
		writeErr(w, http.StatusBadRequest, "baseline_id and candidate_id are required")
		return
	}
	if a.d.Benchmarks == nil {
		writeErr(w, http.StatusServiceUnavailable, "benchmarks need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	baseline, err := a.d.Benchmarks.Get(ctx, req.BaselineID)
	if err != nil {
		writeLookupErr(w, err, "no such baseline run")
		return
	}
	candidate, err := a.d.Benchmarks.Get(ctx, req.CandidateID)
	if err != nil {
		writeLookupErr(w, err, "no such candidate run")
		return
	}
	cmp, err := bench.Compare(baseline.Card, candidate.Card)
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, cmp)
}
