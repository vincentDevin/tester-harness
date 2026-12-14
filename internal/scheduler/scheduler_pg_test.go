package scheduler

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/discovery"
	"tester-harness/internal/events"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/testkit/pgtest"
	"tester-harness/internal/toolapi"
)

type pgFixture struct {
	pool        *pgdb.Pool
	jobs        *pgdb.ScheduledJobs
	runs        *pgdb.JobRuns
	engagements *pgdb.Engagements
}

func newPGFixture(t *testing.T) pgFixture {
	t.Helper()
	pool, err := pgdb.New(context.Background(), pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	return pgFixture{pool: pool, jobs: pgdb.NewScheduledJobs(pool), runs: pgdb.NewJobRuns(pool), engagements: engs}
}

func (f pgFixture) job(t *testing.T, in pgdb.ScheduledJob) pgdb.ScheduledJob {
	t.Helper()
	if in.Name == "" {
		in.Name = "job"
	}
	if in.Cron == "" {
		in.Cron = "@yearly" // never ticks mid-test
	}
	j, err := f.jobs.Create(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	return j
}

func (f pgFixture) engagement(t *testing.T, target, scope string) pgdb.Engagement {
	t.Helper()
	e, err := f.engagements.Start(context.Background(), pgdb.Engagement{Name: "sched", Target: target, Scope: json.RawMessage(scope)})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func (f pgFixture) onlyRun(t *testing.T, jobID int64) pgdb.JobRun {
	t.Helper()
	runs, err := f.runs.ListByJob(context.Background(), jobID)
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 1 {
		t.Fatalf("job %d has %d runs, want 1", jobID, len(runs))
	}
	return runs[0]
}

func TestStartAddRemoveStop(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newPGFixture(t)
	a := f.job(t, pgdb.ScheduledJob{Name: "a", Kind: pgdb.JobKindTrigger, Enabled: true})
	bad := f.job(t, pgdb.ScheduledJob{Name: "bad", Kind: pgdb.JobKindTrigger, Cron: "not a cron", Enabled: true})
	off := f.job(t, pgdb.ScheduledJob{Name: "off", Kind: pgdb.JobKindTrigger, Enabled: false})

	s := New(f.jobs, f.runs, nil, nil, nil, nil, nil)
	if err := s.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Stop)

	registered := func() map[int64]bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		out := map[int64]bool{}
		for id := range s.entries {
			out[id] = true
		}
		return out
	}
	if got := registered(); !got[a.ID] || got[bad.ID] || got[off.ID] || len(got) != 1 {
		t.Fatalf("registered = %v, want only job %d", got, a.ID)
	}
	if err := s.Start(ctx); err == nil || !strings.Contains(err.Error(), "already started") {
		t.Errorf("second Start err = %v", err)
	}
	if s.nextRun(a.ID) == nil {
		t.Error("registered job has no next run")
	}

	s.mu.Lock()
	oldEntry := s.entries[a.ID]
	s.mu.Unlock()
	a.Cron = "@daily"
	if err := s.Add(a); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	newEntry := s.entries[a.ID]
	s.mu.Unlock()
	if newEntry == oldEntry || len(s.cron.Entries()) != 1 {
		t.Errorf("Add must replace the existing entry (old %d new %d, %d entries)", oldEntry, newEntry, len(s.cron.Entries()))
	}
	if err := s.Add(off); err != nil {
		t.Fatal(err)
	}
	if err := s.Add(bad); err == nil {
		t.Error("Add accepted an invalid cron")
	}
	// An invalid cron on an already scheduled job keeps its current schedule.
	s.mu.Lock()
	kept := s.entries[a.ID]
	s.mu.Unlock()
	broken := a
	broken.Cron = "every tuesday"
	if err := s.Add(broken); err == nil {
		t.Error("Add accepted an invalid cron for a scheduled job")
	}
	s.mu.Lock()
	still, ok := s.entries[a.ID]
	s.mu.Unlock()
	if !ok || still != kept || s.nextRun(a.ID) == nil {
		t.Error("a bad cron edit unscheduled the job")
	}
	if got := registered(); len(got) != 2 || !got[a.ID] || !got[off.ID] {
		t.Errorf("after Add registered = %v", got)
	}

	s.Remove(off.ID)
	s.Remove(12345)
	if got := registered(); len(got) != 1 || !got[a.ID] {
		t.Errorf("after Remove registered = %v", got)
	}

	s.Stop()
	if s.nextRun(a.ID) != nil {
		t.Error("stopped scheduler reports a next run")
	}
	if err := s.Add(a); err == nil {
		t.Error("Add after Stop must fail")
	}
	s.Remove(a.ID)

	if err := s.Start(ctx); err != nil {
		t.Fatalf("restart: %v", err)
	}
	if !registered()[a.ID] {
		t.Error("restart did not reload jobs")
	}
}

func TestStartLoadError(t *testing.T) {
	t.Parallel()
	f := newPGFixture(t)
	f.pool.Close()
	s := New(f.jobs, f.runs, nil, nil, nil, nil, nil)
	if err := s.Start(context.Background()); err == nil || !strings.Contains(err.Error(), "load enabled jobs") {
		t.Fatalf("Start err = %v", err)
	}
}

func TestRunNowTriggerRecordsRun(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newPGFixture(t)
	eng := f.engagement(t, "app.example.com", `{"hostnames":["app.example.com"]}`)

	var (
		mu   sync.Mutex
		body map[string]any
	)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		_ = json.Unmarshal(raw, &body)
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(ts.Close)

	job := f.job(t, pgdb.ScheduledJob{
		Name: "hook", Kind: pgdb.JobKindTrigger, EngagementID: &eng.ID, Enabled: true,
		Spec: json.RawMessage(`{"url":"` + ts.URL + `"}`),
	})
	bus := &recBus{}
	s := New(f.jobs, f.runs, nil, nil, bus, nil, nil)
	s.SetEngagements(f.engagements)
	if err := s.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Stop)

	got, err := s.RunNow(ctx, job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != job.ID || got.Name != "hook" {
		t.Errorf("RunNow returned %+v", got)
	}

	run := f.onlyRun(t, job.ID)
	if run.Status != pgdb.JobRunOK || run.FinishedAt == nil || run.EngagementID == nil || *run.EngagementID != eng.ID {
		t.Errorf("run = %+v", run)
	}
	var out struct {
		StatusCode int `json:"status_code"`
	}
	if err := json.Unmarshal(run.Output, &out); err != nil || out.StatusCode != 204 || !strings.Contains(run.Summary, "returned HTTP 204") {
		t.Errorf("run summary %q output %s (%v)", run.Summary, run.Output, err)
	}

	stored, err := f.jobs.Get(ctx, job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.LastRunAt == nil || stored.NextRunAt == nil || !stored.NextRunAt.After(*stored.LastRunAt) {
		t.Errorf("run times last=%v next=%v", stored.LastRunAt, stored.NextRunAt)
	}

	mu.Lock()
	if body["job_id"] != float64(job.ID) || body["engagement_id"] != float64(eng.ID) {
		t.Errorf("envelope = %v", body)
	}
	mu.Unlock()

	evs := bus.events()
	if len(evs) != 1 || evs[0].Status != events.StatusCompleted || evs[0].EngagementID != eng.ID {
		t.Errorf("events = %+v", evs)
	}
}

func TestRunNowUnscheduledJobClearsNextRun(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newPGFixture(t)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	t.Cleanup(ts.Close)

	planned := time.Now().Add(time.Hour)
	eng := f.engagement(t, "unscheduled.example.com", `{}`)
	job := f.job(t, pgdb.ScheduledJob{
		Kind: pgdb.JobKindTrigger, NextRunAt: &planned, EngagementID: &eng.ID,
		Spec: json.RawMessage(`{"url":"` + ts.URL + `"}`),
	})
	bus := &recBus{}
	s := New(f.jobs, f.runs, nil, nil, bus, nil, nil)
	s.SetEngagements(f.engagements)

	if _, err := s.RunNow(ctx, job.ID); err != nil {
		t.Fatal(err)
	}
	run := f.onlyRun(t, job.ID)
	if run.Status != pgdb.JobRunError || !strings.Contains(run.Summary, "HTTP 502") {
		t.Errorf("run = %+v", run)
	}
	stored, err := f.jobs.Get(ctx, job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.LastRunAt == nil || stored.NextRunAt != nil {
		t.Errorf("run times last=%v next=%v, want last set and next cleared", stored.LastRunAt, stored.NextRunAt)
	}
	if evs := bus.events(); len(evs) != 1 || evs[0].Status != events.StatusFailed {
		t.Errorf("events = %+v", evs)
	}

	if _, err := s.RunNow(ctx, job.ID+1000); !errors.Is(err, pgdb.ErrNotFound) {
		t.Errorf("RunNow unknown job err = %v, want ErrNotFound", err)
	}
}

func TestRunJobSurvivesStoreWriteFailures(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newPGFixture(t)

	var jobID int64
	srv := mcp.NewServer(zap.NewNop())
	srv.RegisterTool(toolapi.Tool{Name: "drop-job"}, func(ctx context.Context, _ map[string]any) (*toolapi.ToolResult, error) {
		if err := f.jobs.Delete(ctx, jobID); err != nil {
			return nil, err
		}
		return textResult("dropped", false), nil
	})
	eng := f.engagement(t, "drop.example.com", `{}`)
	job := f.job(t, pgdb.ScheduledJob{Kind: pgdb.JobKindPlaybook, EngagementID: &eng.ID, Spec: json.RawMessage(`{"steps":[{"tool":"drop-job"}]}`)})
	jobID = job.ID

	bus := &recBus{}
	s := New(f.jobs, f.runs, srv, nil, bus, nil, nil)
	s.SetEngagements(f.engagements)
	s.runJob(ctx, job)

	if _, err := f.jobs.Get(ctx, job.ID); !errors.Is(err, pgdb.ErrNotFound) {
		t.Fatalf("job still present: %v", err)
	}
	evs := bus.events()
	if len(evs) != 1 || evs[0].Payload["run_status"] != pgdb.JobRunOK {
		t.Errorf("events = %+v, want one ok run event despite store failures", evs)
	}
}

func TestCronFireRunsPlaybookUnderEngagement(t *testing.T) {
	t.Parallel()
	f := newPGFixture(t)
	eng := f.engagement(t, "198.51.100.7", `{"cidrs":["198.51.100.0/24"]}`)

	var (
		mu   sync.Mutex
		seen []int64
	)
	srv := mcp.NewServer(zap.NewNop())
	srv.RegisterTool(toolapi.Tool{Name: "probe"}, func(ctx context.Context, _ map[string]any) (*toolapi.ToolResult, error) {
		_, id := sandbox.ScopeFromContext(ctx)
		mu.Lock()
		seen = append(seen, id)
		mu.Unlock()
		return textResult("ok", false), nil
	})
	job := f.job(t, pgdb.ScheduledJob{
		Kind: pgdb.JobKindPlaybook, EngagementID: &eng.ID, Enabled: true,
		Spec: json.RawMessage(`{"steps":[{"tool":"probe","args":{"target":"198.51.100.7"}}]}`),
	})

	s := New(f.jobs, f.runs, srv, nil, nil, nil, nil)
	s.SetEngagements(f.engagements)
	runCtx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := s.Start(runCtx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Stop)

	// Run the registered entry's job exactly as a cron tick would.
	s.mu.Lock()
	entry := s.cron.Entry(s.entries[job.ID])
	s.mu.Unlock()
	if !entry.Valid() {
		t.Fatal("job not registered")
	}
	entry.Job.Run()

	run := f.onlyRun(t, job.ID)
	if run.Status != pgdb.JobRunOK || !strings.Contains(run.Summary, "1/1 steps ok") {
		t.Errorf("run = %+v", run)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 1 || seen[0] != eng.ID {
		t.Errorf("probe saw engagements %v, want [%d]", seen, eng.ID)
	}
}

func TestRunDiscoveryStatuses(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newPGFixture(t)
	eng := f.engagement(t, "198.51.100.1", `{"cidrs":["198.51.100.0/30"]}`)

	tool := func(fail bool) toolapi.ToolHandler {
		return func(context.Context, map[string]any) (*toolapi.ToolResult, error) {
			if fail {
				return textResult("scan failed", true), nil
			}
			return textResult("", false), nil
		}
	}
	cases := []struct {
		name                string
		pingFails, portFail bool
		wantStatus          string
		wantSummary         string
	}{
		{"all steps ok", false, false, pgdb.JobRunOK, `discovery "quick": 0 hosts, 0 services across 1 targets (0 step errors)`},
		{"some steps fail", false, true, pgdb.JobRunPartial, "(1 step errors)"},
		{"every step fails", true, true, pgdb.JobRunError, "(2 step errors)"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := mcp.NewServer(zap.NewNop())
			srv.RegisterTool(toolapi.Tool{Name: "nmap-advanced"}, tool(tc.pingFails))
			srv.RegisterTool(toolapi.Tool{Name: "nmap"}, tool(tc.portFail))
			s := New(nil, nil, nil, discovery.New(srv, nil, f.engagements, nil, nil), nil, nil, nil)

			job := pgdb.ScheduledJob{Kind: pgdb.JobKindDiscovery, EngagementID: &eng.ID}
			status, summary, out := s.runDiscovery(ctx, job)
			if status != tc.wantStatus || !strings.Contains(summary, tc.wantSummary) {
				t.Fatalf("got %q %q, want %q containing %q", status, summary, tc.wantStatus, tc.wantSummary)
			}
			var res discovery.SweepResult
			if err := json.Unmarshal(out, &res); err != nil || res.EngagementID != eng.ID || res.StepsRun != 2 {
				t.Errorf("output = %+v (%v)", res, err)
			}
		})
	}
}
