package scheduler

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/valdrift"
)

// Two runs of the same job: a pair detected on the first and missed on the
// second regresses, publishes detection_regressed and shows in the history; a
// pair the source could not answer is not assessable, never a regression.
func TestValidationRegressionIsPublishedAndCharted(t *testing.T) {
	t.Parallel()
	f := newPGFixture(t)
	b := &fakeBeacons{verdicts: map[int64]string{1: "detected", 2: "detected", 3: "missed", 4: "unknown"}}
	s, eng := f.validationScheduler(t, b)
	bus := &recBus{}
	s.bus = bus
	job := f.job(t, pgdb.ScheduledJob{Kind: pgdb.JobKindValidation, EngagementID: &eng.ID, Enabled: true,
		Spec: json.RawMessage(`{"techniques":["linux-cron-beacon"],"boxes":["box-a","box-b"]}`)})
	store := pgdb.NewValidationRuns(f.pool)

	if h, err := LoadValidationHistory(context.Background(), store, job.ID, 0); err != nil || len(h.Runs) != 0 || len(h.Drift) != 0 {
		t.Fatalf("history before any run = %+v (%v)", h, err)
	}
	s.runJob(context.Background(), job)
	h, err := LoadValidationHistory(context.Background(), store, job.ID, 0)
	if err != nil || len(h.Runs) != 1 || len(h.Drift) != 2 || h.Drift[0].Change != valdrift.NewBaseline {
		t.Fatalf("history after one run = %+v (%v), want new baselines", h, err)
	}

	s.runJob(context.Background(), job)
	var regressed []events.ActivityEvent
	for _, ev := range bus.events() {
		if ev.Type == events.TypeDetectionRegressed {
			regressed = append(regressed, ev)
		}
	}
	if len(regressed) != 1 || regressed[0].Payload["box"] != "box-a" || regressed[0].Severity != "high" || regressed[0].EngagementID != eng.ID {
		t.Fatalf("regression events = %+v, want one for box-a", regressed)
	}
	h, err = LoadValidationHistory(context.Background(), store, job.ID, 0)
	if err != nil || len(h.Runs) != 2 || h.Regressions != 1 {
		t.Fatalf("history after two runs = %+v (%v)", h, err)
	}
	changes := map[string]valdrift.Change{}
	for _, d := range h.Drift {
		changes[d.Box] = d.Change
	}
	if changes["box-a"] != valdrift.Regression || changes["box-b"] != valdrift.NotAssessable {
		t.Errorf("drift = %v, want box-a regression and box-b not assessable", changes)
	}
	runs, _ := f.runs.ListByJob(context.Background(), job.ID)
	if len(runs) != 2 || !strings.Contains(runs[0].Summary+runs[1].Summary, "1 regressed") {
		t.Errorf("run summaries = %q / %q", runs[0].Summary, runs[1].Summary)
	}
}

func TestValidationHistorySkipsRunningAndFailsClosed(t *testing.T) {
	t.Parallel()
	f := newPGFixture(t)
	eng := f.engagement(t, "hist.example.com", `{}`)
	store := pgdb.NewValidationRuns(f.pool)
	jobRun := f.jobRun(t, eng.ID)
	run, err := store.StartRun(context.Background(), jobRun, eng.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RecordResult(context.Background(), pgdb.ValidationResult{RunID: run, TechniqueID: "t", Box: "b", Verdict: "detected"}); err != nil {
		t.Fatal(err)
	}
	var jobID int64
	if err := f.pool.QueryRow(context.Background(), `SELECT job_id FROM harness.job_runs WHERE id = $1`, jobRun).Scan(&jobID); err != nil {
		t.Fatal(err)
	}
	h, err := LoadValidationHistory(context.Background(), store, jobID, 5)
	if err != nil || len(h.Runs) != 1 || len(h.Drift) != 0 {
		t.Errorf("a running run is listed but not compared: %+v (%v)", h, err)
	}

	// The previous-run lookup fails closed: no drift, no events.
	s := New(nil, nil, nil, nil, &recBus{}, nil, nil)
	s.validations = store
	if _, err := f.pool.Exec(context.Background(), `DROP TABLE harness.validation_results`); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadValidationHistory(context.Background(), store, jobID, 5); err == nil {
		t.Error("unreadable results must be an error")
	}
	id := eng.ID
	finished := pgdb.ScheduledJob{ID: jobID, EngagementID: &id}
	if err := store.FinishRun(context.Background(), run, pgdb.ValidationStatusOK); err != nil {
		t.Fatal(err)
	}
	if d := s.publishRegressions(context.Background(), finished, 0, nil); d != nil {
		t.Errorf("drift with unreadable results = %v, want nil", d)
	}
	f.pool.Close()
	if _, err := LoadValidationHistory(context.Background(), store, jobID, 5); err == nil {
		t.Error("a closed pool must be an error")
	}
	if d := s.publishRegressions(context.Background(), finished, 0, nil); d != nil {
		t.Errorf("drift on a closed pool = %v, want nil", d)
	}
}

func TestPublishRegressionsWithoutBus(t *testing.T) {
	t.Parallel()
	f := newPGFixture(t)
	s := New(nil, nil, nil, nil, nil, nil, nil)
	s.validations = pgdb.NewValidationRuns(f.pool)
	id := int64(1)
	cur := []pgdb.ValidationResult{{TechniqueID: "t", Box: "b", Verdict: "missed"}}
	if d := s.publishRegressions(context.Background(), pgdb.ScheduledJob{ID: 99, EngagementID: &id}, 0, cur); len(d) != 1 {
		t.Errorf("drift without a bus = %v", d)
	}
}
