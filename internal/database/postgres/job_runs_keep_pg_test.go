package postgres

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// Deleting a scheduled job keeps its run history and the validation results
// hanging off those runs; the runs just lose their job id.
func TestDeletingAJobKeepsItsRuns(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	engs, _, pool := newEngagementsStore(t)
	eng, err := engs.Start(ctx, Engagement{Name: "keep", Target: "web-01", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	jobs := NewScheduledJobs(pool)
	job, err := jobs.Create(ctx, ScheduledJob{Name: "nightly", EngagementID: &eng.ID, Kind: JobKindValidation,
		Spec: json.RawMessage(`{}`), Cron: "0 3 * * *", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	runs := NewJobRuns(pool)
	runID, err := runs.Start(ctx, job.ID, &eng.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := runs.Finish(ctx, runID, JobRunOK, "done", nil); err != nil {
		t.Fatal(err)
	}
	vals := NewValidationRuns(pool)
	valRun, err := vals.StartRun(ctx, runID, eng.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := vals.RecordResult(ctx, ValidationResult{RunID: valRun, TechniqueID: "beacon", Box: "web-01",
		Verdict: ValidationVerdictDetected}); err != nil {
		t.Fatal(err)
	}

	before, err := runs.ListByJob(ctx, job.ID)
	if err != nil || len(before) != 1 || before[0].JobID == nil || *before[0].JobID != job.ID {
		t.Fatalf("before delete: %+v, %v; want one run naming job %d", before, err, job.ID)
	}
	if err := jobs.Delete(ctx, job.ID); err != nil {
		t.Fatal(err)
	}

	kept, err := runs.ListByEngagement(ctx, eng.ID)
	if err != nil || len(kept) != 1 {
		t.Fatalf("after delete: ListByEngagement = %d runs, %v; want the run kept", len(kept), err)
	}
	if kept[0].ID != runID || kept[0].JobID != nil || kept[0].Status != JobRunOK {
		t.Errorf("kept run = %+v (job id %v), want run %d with no job id", kept[0], kept[0].JobID, runID)
	}
	if b, err := json.Marshal(kept[0]); err != nil || !strings.Contains(string(b), `"job_id":null`) {
		t.Errorf("kept run JSON = %s, want job_id null", b)
	}
	results, err := vals.Results(ctx, valRun)
	if err != nil || len(results) != 1 {
		t.Errorf("validation results after delete = %d, %v; want them kept", len(results), err)
	}
}
