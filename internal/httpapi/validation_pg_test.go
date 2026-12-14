package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"testing"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/scheduler"
	"tester-harness/internal/testkit/pgtest"
)

func TestJobValidation(t *testing.T) {
	t.Parallel()
	if code := get(New(Deps{}).Handler(), "/api/jobs/1/validation").Code; code != http.StatusServiceUnavailable {
		t.Errorf("no store = %d, want 503", code)
	}
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "val", Target: "val.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	job, err := pgdb.NewScheduledJobs(pool).Create(ctx, pgdb.ScheduledJob{Name: "v", Kind: pgdb.JobKindValidation, Cron: "@yearly",
		EngagementID: &eng.ID, Spec: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	jobRun, err := pgdb.NewJobRuns(pool).Start(ctx, job.ID, &eng.ID)
	if err != nil {
		t.Fatal(err)
	}
	store := pgdb.NewValidationRuns(pool)
	run, _ := store.StartRun(ctx, jobRun, eng.ID)
	_ = store.RecordResult(ctx, pgdb.ValidationResult{RunID: run, TechniqueID: "linux-cron-beacon", Box: "web-01", Verdict: "missed"})
	_ = store.FinishRun(ctx, run, pgdb.ValidationStatusOK)

	h := New(Deps{Validations: store}).Handler()
	got := mustOK[scheduler.ValidationHistory](t, h, "/api/jobs/"+strconv.FormatInt(job.ID, 10)+"/validation")
	if got.JobID != job.ID || len(got.Runs) != 1 || len(got.Drift) != 1 || got.Drift[0].Change != "new_baseline" {
		t.Errorf("history = %+v", got)
	}
	if code := get(h, "/api/jobs/x/validation").Code; code != http.StatusBadRequest {
		t.Errorf("bad id = %d, want 400", code)
	}
	pool.Close()
	if code := get(h, "/api/jobs/1/validation").Code; code != http.StatusInternalServerError {
		t.Errorf("closed pool = %d, want 500", code)
	}
}
