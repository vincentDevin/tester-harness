package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestJobRunsNilReceiver(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	if NewJobRuns(nil) != nil {
		t.Error("NewJobRuns(nil) must return a nil store")
	}
	var r *JobRuns
	if _, err := r.Start(ctx, 1, nil); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Errorf("Start = %v", err)
	}
	if err := r.Finish(ctx, 1, JobRunOK, "", nil); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Errorf("Finish = %v", err)
	}
	if _, err := r.ListByJob(ctx, 1); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Errorf("ListByJob = %v", err)
	}
	if _, err := r.ListByEngagement(ctx, 1); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Errorf("ListByEngagement = %v", err)
	}
}

func TestJobRunsLifecycle(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	engs, _, pool := newEngagementsStore(t)
	jobs := NewScheduledJobs(pool)
	runs := NewJobRuns(pool)
	eng, err := engs.Start(ctx, Engagement{Name: "jr", Target: "host.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	job, err := jobs.Create(ctx, ScheduledJob{Name: "j", Kind: JobKindDiscovery, Cron: "@every 1h", EngagementID: &eng.ID})
	if err != nil {
		t.Fatal(err)
	}
	bare, err := jobs.Create(ctx, ScheduledJob{Name: "bare", Kind: JobKindTrigger, Cron: "@every 1h"})
	if err != nil {
		t.Fatal(err)
	}

	first, err := runs.Start(ctx, job.ID, &eng.ID)
	if err != nil {
		t.Fatal(err)
	}
	second, err := runs.Start(ctx, job.ID, &eng.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runs.Start(ctx, bare.ID, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := runs.Start(ctx, 987654, nil); err == nil || !strings.Contains(err.Error(), "start job run") {
		t.Errorf("Start(unknown job) = %v, want wrapped FK error", err)
	}

	if err := runs.Finish(ctx, first, JobRunPartial, "2 of 3", json.RawMessage(`{"hosts":2}`)); err != nil {
		t.Fatal(err)
	}
	if err := runs.Finish(ctx, second, JobRunError, "boom", nil); err != nil {
		t.Fatal(err)
	}

	got, err := runs.ListByJob(ctx, job.ID)
	if err != nil || len(got) != 2 {
		t.Fatalf("ListByJob = %d, %v, want 2", len(got), err)
	}
	if got[0].ID != second || got[1].ID != first {
		t.Errorf("order = %d,%d want newest first (%d,%d)", got[0].ID, got[1].ID, second, first)
	}
	if got[1].Status != JobRunPartial || got[1].Summary != "2 of 3" || got[1].FinishedAt == nil || string(got[1].Output) != `{"hosts": 2}` {
		t.Errorf("finished run = %+v (output %s)", got[1], got[1].Output)
	}
	if got[0].Status != JobRunError || string(got[0].Output) != `{}` {
		t.Errorf("nil output must persist as {}: %+v (output %s)", got[0], got[0].Output)
	}
	if got[0].EngagementID == nil || *got[0].EngagementID != eng.ID {
		t.Errorf("engagement id = %v", got[0].EngagementID)
	}

	byEng, err := runs.ListByEngagement(ctx, eng.ID)
	if err != nil || len(byEng) != 2 {
		t.Errorf("ListByEngagement = %d, %v, want 2", len(byEng), err)
	}
	if none, err := runs.ListByJob(ctx, 987654); err != nil || none == nil || len(none) != 0 {
		t.Errorf("ListByJob(unknown) = %#v, %v, want empty non-nil", none, err)
	}
}

func TestJobRunsFinishValidation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	runs := NewJobRuns(newTestPool(t))
	if err := runs.Finish(ctx, 1, "bogus", "", nil); err == nil || !strings.Contains(err.Error(), "invalid status") {
		t.Errorf("bogus status = %v", err)
	}
	if err := runs.Finish(ctx, 1, JobRunRunning, "", nil); err == nil || !strings.Contains(err.Error(), "terminal status") {
		t.Errorf("running status = %v", err)
	}
	if err := runs.Finish(ctx, 987654, JobRunOK, "", nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("Finish(unknown) = %v, want ErrNotFound", err)
	}
}

func TestJobRunsClosedPool(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	runs := NewJobRuns(closedPoolForStoreCov(t))
	if _, err := runs.Start(ctx, 1, nil); err == nil {
		t.Error("Start = nil, want error")
	}
	if err := runs.Finish(ctx, 1, JobRunOK, "", nil); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("Finish = %v, want wrapped exec error", err)
	}
	if _, err := runs.ListByJob(ctx, 1); err == nil || !strings.Contains(err.Error(), "list job runs") {
		t.Errorf("ListByJob = %v", err)
	}
}
