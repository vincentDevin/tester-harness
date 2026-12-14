package postgres

import (
	"context"
	"encoding/json"
	"testing"
)

func i64(v int64) *int64 { return &v }

func TestValidationRunsLifecycle(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	p := newTestPool(t)
	engs := NewEngagements(p)
	engs.SetTargets(NewTargets(p))
	eng, err := engs.Start(ctx, Engagement{Name: "validate", Target: "web-01", Status: EngagementInProgress})
	if err != nil {
		t.Fatal(err)
	}
	jobs := NewScheduledJobs(p)
	job, err := jobs.Create(ctx, ScheduledJob{Name: "nightly", EngagementID: &eng.ID, Kind: "validation", Spec: json.RawMessage(`{}`), Cron: "0 3 * * *", Enabled: true})
	if err != nil {
		t.Fatalf("create validation job: %v", err)
	}
	runs := NewJobRuns(p)
	jobRunID, err := runs.Start(ctx, job.ID, &eng.ID)
	if err != nil {
		t.Fatal(err)
	}

	store := NewValidationRuns(p)
	runID, err := store.StartRun(ctx, jobRunID, eng.ID)
	if err != nil {
		t.Fatalf("start run: %v", err)
	}
	if err := store.RecordResult(ctx, ValidationResult{
		RunID: runID, TechniqueID: "beacon", Box: "web-01", ATTCK: "T1071.001",
		Verdict: ValidationVerdictDetected, MatchBasis: "technique", RuleID: "r1", LatencyMS: i64(1200), ObservationID: i64(9),
	}); err != nil {
		t.Fatalf("record result: %v", err)
	}
	// An upsert overwrites the same pair.
	if err := store.RecordResult(ctx, ValidationResult{RunID: runID, TechniqueID: "beacon", Box: "web-01", Verdict: ValidationVerdictMissed}); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordResult(ctx, ValidationResult{RunID: runID, TechniqueID: "cron", Box: "web-01", Verdict: ValidationVerdictUnknown}); err != nil {
		t.Fatal(err)
	}
	if err := store.FinishRun(ctx, runID, ValidationStatusPartial); err != nil {
		t.Fatalf("finish: %v", err)
	}

	results, err := store.Results(ctx, runID)
	if err != nil || len(results) != 2 {
		t.Fatalf("results: %v (n=%d)", err, len(results))
	}
	if results[0].TechniqueID != "beacon" || results[0].Verdict != ValidationVerdictMissed {
		t.Errorf("upsert did not overwrite: %+v", results[0])
	}

	history, err := store.RunsForJob(ctx, job.ID, 0)
	if err != nil || len(history) != 1 || history[0].ID != runID || history[0].Status != ValidationStatusPartial || history[0].FinishedAt == nil {
		t.Fatalf("runs for job: %v (%+v)", err, history)
	}
}

func TestValidationRunsNilStore(t *testing.T) {
	t.Parallel()
	var s *ValidationRuns
	ctx := context.Background()
	if _, err := s.StartRun(ctx, 1, 1); err == nil {
		t.Error("nil StartRun")
	}
	if err := s.RecordResult(ctx, ValidationResult{}); err == nil {
		t.Error("nil RecordResult")
	}
	if err := s.FinishRun(ctx, 1, "ok"); err == nil {
		t.Error("nil FinishRun")
	}
	if _, err := s.Results(ctx, 1); err == nil {
		t.Error("nil Results")
	}
	if _, err := s.RunsForJob(ctx, 1, 0); err == nil {
		t.Error("nil RunsForJob")
	}
	if NewValidationRuns(nil) != nil {
		t.Error("NewValidationRuns(nil) should be nil")
	}
}
