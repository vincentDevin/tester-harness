package builtin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/discovery"
	"tester-harness/internal/execgate"
	"tester-harness/internal/mcp"
	"tester-harness/internal/scheduler"
	"tester-harness/internal/testkit/pgtest"
)

// autonomyCovApprover decides every pending approval for an engagement until
// the test ends, recording the reasons the operator would have read.
type autonomyCovApprover struct {
	mu      sync.Mutex
	reasons []string
}

func (a *autonomyCovApprover) seen() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.reasons...)
}

func startAutonomyCovApprover(t *testing.T, approvals *pgdb.Approvals, engID int64, approve bool) *autonomyCovApprover {
	t.Helper()
	a := &autonomyCovApprover{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(10 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
			reqs, err := approvals.List(ctx, pgdb.ApprovalPending, engID, 10)
			if err != nil {
				continue
			}
			for _, r := range reqs {
				if _, err := approvals.Decide(ctx, r.ID, approve, "operator", ""); err == nil {
					a.mu.Lock()
					a.reasons = append(a.reasons, r.Reason)
					a.mu.Unlock()
				}
			}
		}
	}()
	t.Cleanup(func() { cancel(); <-done })
	return a
}

type autonomyCovFixture struct {
	autonomyFixture
	ctx       context.Context
	sched     *scheduler.Scheduler
	hits      *int32
	hookURL   string
	pool      *pgdb.Pool
	approvals *pgdb.Approvals
}

// newAutonomyCovFixture wires every autonomy dependency: a started scheduler
// (trigger jobs POST to a local test server) and a discovery sweeper.
func newAutonomyCovFixture(t *testing.T) autonomyCovFixture {
	t.Helper()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatalf("postgres.New: %v", err)
	}
	t.Cleanup(pool.Close)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "cov", Target: "app.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	other, err := engs.Start(ctx, pgdb.Engagement{Name: "cov-other", Target: "other.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var count int32
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		count++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(hook.Close)

	srv := mcp.NewServer(zap.NewNop())
	jobs, runs, approvals := pgdb.NewScheduledJobs(pool), pgdb.NewJobRuns(pool), pgdb.NewApprovals(pool)
	sweeper := discovery.New(srv, pgdb.NewDiscoveredHosts(pool), engs, nil, nil)
	sched := scheduler.New(jobs, runs, srv, sweeper, nil, nil, nil)
	sched.SetEngagements(engs)
	if err := sched.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sched.Stop)

	registerAutonomyTools(autonomyDeps{
		server: srv, jobs: jobs, runs: runs, scheduler: sched, sweeper: sweeper,
		approval: execgate.OperatorApproval{Gate: approvals, Timeout: 30 * time.Second, Poll: 20 * time.Millisecond},
	})
	return autonomyCovFixture{
		autonomyFixture: autonomyFixture{srv: srv, jobs: jobs, approvals: approvals, eng: eng, other: other},
		ctx:             boundCtx(eng.ID), sched: sched, hits: &count, hookURL: hook.URL, pool: pool, approvals: approvals,
	}
}

func (f autonomyCovFixture) createJob(t *testing.T, args map[string]interface{}) map[string]interface{} {
	t.Helper()
	text, isErr := f.call(t, f.ctx, mcp.ToolScheduleCreate, args)
	if isErr {
		t.Fatalf("schedule_create: %s", text)
	}
	var out map[string]interface{}
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestAutonomyToolsRequirePostgres(t *testing.T) {
	t.Parallel()
	srv := mcp.NewServer(zap.NewNop())
	registerAutonomyTools(autonomyDeps{server: srv})
	for tool, args := range map[string]map[string]interface{}{
		mcp.ToolScheduleCreate:     {"name": "x", "kind": "trigger", "cron": "@hourly"},
		mcp.ToolScheduleList:       {},
		mcp.ToolScheduleDelete:     {"id": 1},
		mcp.ToolScheduleRunNow:     {"id": 1},
		mcp.ToolScheduleSetEnabled: {"id": 1, "enabled": true},
		mcp.ToolDiscoverySweep:     {"engagement_id": 1},
		mcp.ToolJobRuns:            {"job_id": 1},
	} {
		res, _, err := srv.CallTool(context.Background(), tool, args)
		if err != nil {
			t.Fatal(err)
		}
		if !res.IsError || !strings.Contains(res.Content[0].Text, "require") {
			t.Errorf("%s without stores = %+v", tool, res)
		}
	}
	if res := (autonomyDeps{}).approveJobAction(context.Background(), 1, "t", "run now", nil); res == nil || !strings.Contains(res.Content[0].Text, "require Postgres") {
		t.Errorf("approveJobAction without jobs = %+v", res)
	}
}

func TestAutonomyCreateValidationAndLiveSchedule(t *testing.T) {
	t.Parallel()
	f := newAutonomyCovFixture(t)
	approver := startAutonomyCovApprover(t, f.approvals, f.eng.ID, true)

	if text, isErr := f.call(t, f.ctx, mcp.ToolScheduleCreate, map[string]interface{}{"name": "a", "kind": "trigger", "cron": "@hourly", "spec": "{nope"}); !isErr || !strings.Contains(text, "valid JSON") {
		t.Errorf("bad spec = %q", text)
	}
	mismatch := map[string]interface{}{"name": "a", "kind": "trigger", "cron": "@hourly", "engagement_id": "x"}
	if text, isErr := f.call(t, f.ctx, mcp.ToolScheduleCreate, mismatch); !isErr || !strings.Contains(text, "engagement_id must be") {
		t.Errorf("non-numeric engagement_id = %q", text)
	}
	if text, isErr := f.call(t, f.ctx, mcp.ToolScheduleCreate, map[string]interface{}{"name": "", "kind": "trigger", "cron": "@hourly"}); !isErr || !strings.Contains(text, "are required") {
		t.Errorf("missing name = %q", text)
	}
	if text, isErr := f.call(t, f.ctx, mcp.ToolScheduleCreate, map[string]interface{}{"name": "a", "kind": "bogus", "cron": "@hourly"}); !isErr || !strings.Contains(text, "are required") {
		t.Errorf("bogus kind = %q", text)
	}

	// Valid cron on a running scheduler: no warning, and own engagement_id is accepted.
	ok := f.createJob(t, map[string]interface{}{
		"name": "pb", "kind": pgdb.JobKindPlaybook, "cron": "@every 1h", "engagement_id": float64(f.eng.ID),
		"spec": `{"steps":[{"tool":"whois","args":{}},{"tool":"nmap","args":{}}]}`,
	})
	if _, warned := ok["schedule_warning"]; warned {
		t.Errorf("valid cron produced warning: %v", ok["schedule_warning"])
	}
	// Invalid cron: persisted, but the live schedule refuses it.
	bad := f.createJob(t, map[string]interface{}{"name": "disc", "kind": pgdb.JobKindDiscovery, "cron": "not a cron", "spec": `{"profile":"web"}`})
	if w, _ := bad["schedule_warning"].(string); !strings.Contains(w, "not added to the live schedule") {
		t.Errorf("invalid cron warning = %q", w)
	}
	joined := strings.Join(approver.seen(), "\n")
	for _, want := range []string{": runs whois, nmap", ": discovery sweep (profile web)"} {
		if !strings.Contains(joined, want) {
			t.Errorf("approval reasons missing %q:\n%s", want, joined)
		}
	}
}

func TestAutonomyListDeleteFilters(t *testing.T) {
	t.Parallel()
	f := newAutonomyCovFixture(t)
	startAutonomyCovApprover(t, f.approvals, f.eng.ID, true)
	f.createJob(t, triggerJobArgs())

	var listed struct {
		Count int `json:"count"`
	}
	for filter, want := range map[interface{}]int{nil: 1, float64(f.eng.ID): 1, float64(f.other.ID): 0} {
		args := map[string]interface{}{}
		if filter != nil {
			args["engagement_id"] = filter
		}
		text, isErr := f.call(t, f.ctx, mcp.ToolScheduleList, args)
		if isErr {
			t.Fatal(text)
		}
		if err := json.Unmarshal([]byte(text), &listed); err != nil || listed.Count != want {
			t.Errorf("list filter %v = %q, want count %d", filter, text, want)
		}
	}

	if text, isErr := f.call(t, f.ctx, mcp.ToolScheduleDelete, map[string]interface{}{}); !isErr || !strings.Contains(text, "Missing or invalid `id`") {
		t.Errorf("delete without id = %q", text)
	}
	if text, isErr := f.call(t, f.ctx, mcp.ToolScheduleDelete, map[string]interface{}{"id": float64(987654)}); !isErr {
		t.Errorf("delete of unknown job = %q, want error", text)
	}
	jobs, _ := f.jobs.List(context.Background(), false)
	if text, isErr := f.call(t, f.ctx, mcp.ToolScheduleDelete, map[string]interface{}{"id": float64(jobs[0].ID)}); isErr || !strings.Contains(text, `"deleted": true`) {
		t.Errorf("delete = %q", text)
	}
}

func TestAutonomyRunNowAndJobRuns(t *testing.T) {
	t.Parallel()
	f := newAutonomyCovFixture(t)
	startAutonomyCovApprover(t, f.approvals, f.eng.ID, true)
	job := f.createJob(t, map[string]interface{}{
		"name": "ping", "kind": pgdb.JobKindTrigger, "cron": "@every 1h", "spec": `{"url":"` + f.hookURL + `"}`,
	})["job"].(map[string]interface{})
	id := job["id"].(float64)

	if text, isErr := f.call(t, f.ctx, mcp.ToolScheduleRunNow, map[string]interface{}{}); !isErr || !strings.Contains(text, "Missing or invalid `id`") {
		t.Errorf("run_now without id = %q", text)
	}
	if text, isErr := f.call(t, f.ctx, mcp.ToolScheduleRunNow, map[string]interface{}{"id": float64(987654)}); !isErr || !strings.Contains(text, "not found") {
		t.Errorf("run_now unknown = %q", text)
	}
	text, isErr := f.call(t, f.ctx, mcp.ToolScheduleRunNow, map[string]interface{}{"id": id, "reason": "smoke"})
	if isErr || !strings.Contains(text, `"ran": true`) || !strings.Contains(text, `"status": "ok"`) {
		t.Fatalf("run_now = %q (err=%v)", text, isErr)
	}
	if *f.hits != 1 {
		t.Errorf("trigger endpoint hit %d times, want 1", *f.hits)
	}

	// Runs by job and by engagement; neither selector is refused.
	for _, args := range []map[string]interface{}{{"job_id": id}, {"engagement_id": float64(f.eng.ID)}} {
		text, isErr := f.call(t, f.ctx, mcp.ToolJobRuns, args)
		if isErr || !strings.Contains(text, `"count": 1`) {
			t.Errorf("job_runs %v = %q", args, text)
		}
	}
	for _, args := range []map[string]interface{}{{}, {"job_id": float64(-1)}, {"engagement_id": float64(0)}} {
		if text, isErr := f.call(t, f.ctx, mcp.ToolJobRuns, args); !isErr || !strings.Contains(text, "Provide either") {
			t.Errorf("job_runs %v = %q", args, text)
		}
	}

	// A job with no engagement cannot be run.
	orphan, err := f.jobs.Create(context.Background(), pgdb.ScheduledJob{Name: "orphan", Kind: pgdb.JobKindTrigger, Cron: "@hourly", Enabled: true, Spec: json.RawMessage(`{"url":"` + f.hookURL + `"}`)})
	if err != nil {
		t.Fatal(err)
	}
	if text, isErr := f.call(t, f.ctx, mcp.ToolScheduleRunNow, map[string]interface{}{"id": float64(orphan.ID)}); !isErr || !strings.Contains(text, "has no engagement") {
		t.Errorf("run_now orphan = %q", text)
	}
}

func TestAutonomyRunNowDeniedAndNoScheduler(t *testing.T) {
	t.Parallel()
	f := newAutonomyCovFixture(t)
	otherJob, err := f.jobs.Create(context.Background(), pgdb.ScheduledJob{
		Name: "o", EngagementID: &f.other.ID, Kind: pgdb.JobKindTrigger, Cron: "@hourly", Enabled: true,
		Spec: json.RawMessage(`{"url":"` + f.hookURL + `"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	startAutonomyCovApprover(t, f.approvals, f.other.ID, false)
	if text, isErr := f.call(t, f.ctx, mcp.ToolScheduleRunNow, map[string]interface{}{"id": float64(otherJob.ID)}); !isErr || !strings.Contains(text, "not changed") {
		t.Errorf("denied run_now = %q", text)
	}
	if *f.hits != 0 {
		t.Errorf("denied run_now fired the trigger %d times", *f.hits)
	}
	// Without a scheduler the tool refuses outright.
	srv := mcp.NewServer(zap.NewNop())
	registerAutonomyTools(autonomyDeps{server: srv, jobs: f.jobs})
	res, _, _ := srv.CallTool(context.Background(), mcp.ToolScheduleRunNow, map[string]interface{}{"id": 1})
	if !res.IsError || !strings.Contains(res.Content[0].Text, "requires the scheduler") {
		t.Errorf("run_now without scheduler = %+v", res)
	}
	res, _, _ = srv.CallTool(context.Background(), mcp.ToolDiscoverySweep, map[string]interface{}{"engagement_id": 1})
	if !res.IsError || !strings.Contains(res.Content[0].Text, "requires the discovery sweeper") {
		t.Errorf("sweep without sweeper = %+v", res)
	}
	res, _, _ = srv.CallTool(context.Background(), mcp.ToolJobRuns, map[string]interface{}{"job_id": 1})
	if !res.IsError {
		t.Errorf("job_runs without runs store = %+v", res)
	}
}

func TestAutonomySetEnabledReconcilesSchedule(t *testing.T) {
	t.Parallel()
	f := newAutonomyCovFixture(t)
	startAutonomyCovApprover(t, f.approvals, f.eng.ID, true)
	job := f.createJob(t, map[string]interface{}{
		"name": "ping", "kind": pgdb.JobKindTrigger, "cron": "@every 1h", "spec": `{"url":"` + f.hookURL + `"}`,
	})["job"].(map[string]interface{})
	id := job["id"].(float64)

	if text, isErr := f.call(t, f.ctx, mcp.ToolScheduleSetEnabled, map[string]interface{}{"enabled": true}); !isErr || !strings.Contains(text, "Missing or invalid `id`") {
		t.Errorf("set_enabled without id = %q", text)
	}
	if text, isErr := f.call(t, f.ctx, mcp.ToolScheduleSetEnabled, map[string]interface{}{"id": id}); !isErr || !strings.Contains(text, "Missing required `enabled`") {
		t.Errorf("set_enabled without flag = %q", text)
	}
	if text, isErr := f.call(t, f.ctx, mcp.ToolScheduleSetEnabled, map[string]interface{}{"id": id, "enabled": false}); isErr || !strings.Contains(text, "enabled=false") {
		t.Errorf("disable = %q", text)
	}
	if text, isErr := f.call(t, f.ctx, mcp.ToolScheduleSetEnabled, map[string]interface{}{"id": id, "enabled": true, "reason": "resume"}); isErr || !strings.Contains(text, "enabled=true") || strings.Contains(text, "schedule_warning") {
		t.Errorf("enable = %q", text)
	}
	if text, isErr := f.call(t, f.ctx, mcp.ToolScheduleSetEnabled, map[string]interface{}{"id": float64(987654), "enabled": true}); !isErr || !strings.Contains(text, "not found") {
		t.Errorf("enable unknown = %q", text)
	}
	if text, isErr := f.call(t, f.ctx, mcp.ToolScheduleSetEnabled, map[string]interface{}{"id": float64(987654), "enabled": false}); !isErr {
		t.Errorf("disable unknown = %q, want error", text)
	}
}

func TestAutonomyDiscoverySweepTool(t *testing.T) {
	t.Parallel()
	f := newAutonomyCovFixture(t)
	if text, isErr := f.call(t, f.ctx, mcp.ToolDiscoverySweep, map[string]interface{}{}); !isErr || !strings.Contains(text, "engagement_id") {
		t.Errorf("sweep without id = %q", text)
	}
	if text, isErr := f.call(t, f.ctx, mcp.ToolDiscoverySweep, map[string]interface{}{"engagement_id": float64(f.eng.ID), "profile": "nope"}); !isErr || !strings.Contains(text, "unknown profile") {
		t.Errorf("sweep unknown profile = %q", text)
	}
	text, isErr := f.call(t, f.ctx, mcp.ToolDiscoverySweep, map[string]interface{}{"engagement_id": float64(f.eng.ID)})
	if isErr || !strings.Contains(text, `"profile": "quick"`) {
		t.Errorf("sweep default profile = %q (err=%v)", text, isErr)
	}
}

func TestJobApprovalHelpers(t *testing.T) {
	t.Parallel()
	args := jobApprovalArgs("create", 3, "n", "trigger", "@hourly",
		json.RawMessage(`{"url":"https://hooks.example.net/in","headers":{"X-B":"secret","A-Key":"secret"}}`), "because")
	raw, _ := json.Marshal(args)
	if strings.Contains(string(raw), "secret") || args["job_id"] != int64(3) || args["agent_reason"] != "because" {
		t.Errorf("jobApprovalArgs leaks or misses fields: %s", raw)
	}
	if got := args["spec"].(map[string]any)["headers"]; got == nil || strings.Join(got.([]string), ",") != "A-Key,X-B" {
		t.Errorf("header names = %v", got)
	}
	if got := jobEffect("other", nil); got != "" {
		t.Errorf("jobEffect(unknown kind) = %q", got)
	}
	if !validJobKind(pgdb.JobKindTrigger) || validJobKind("") {
		t.Error("validJobKind misclassifies")
	}
}
