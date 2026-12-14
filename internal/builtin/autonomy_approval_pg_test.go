package builtin

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/execgate"
	"tester-harness/internal/mcp"
	"tester-harness/internal/testkit/pgtest"
)

type autonomyFixture struct {
	srv       *mcp.Server
	jobs      *pgdb.ScheduledJobs
	approvals *pgdb.Approvals
	eng       pgdb.Engagement
	other     pgdb.Engagement
}

func newAutonomyFixture(t *testing.T) autonomyFixture {
	t.Helper()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatalf("postgres.New: %v", err)
	}
	t.Cleanup(pool.Close)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "jobs", Target: "app.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	other, err := engs.Start(ctx, pgdb.Engagement{Name: "other", Target: "other.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	f := autonomyFixture{srv: mcp.NewServer(zap.NewNop()), jobs: pgdb.NewScheduledJobs(pool), approvals: pgdb.NewApprovals(pool), eng: eng, other: other}
	registerAutonomyTools(autonomyDeps{
		server: f.srv, jobs: f.jobs, runs: pgdb.NewJobRuns(pool),
		approval: execgate.OperatorApproval{Gate: f.approvals, Timeout: 30 * time.Second, Poll: 20 * time.Millisecond},
	})
	return f
}

func (f autonomyFixture) call(t *testing.T, ctx context.Context, tool string, args map[string]interface{}) (string, bool) {
	t.Helper()
	res, _, err := f.srv.CallTool(ctx, tool, args)
	if err != nil {
		t.Fatalf("%s: %v", tool, err)
	}
	return res.Content[0].Text, res.IsError
}

func (f autonomyFixture) jobCount(t *testing.T) int {
	t.Helper()
	all, err := f.jobs.List(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	return len(all)
}

func triggerJobArgs() map[string]interface{} {
	return map[string]interface{}{
		"name": "beacon", "kind": pgdb.JobKindTrigger, "cron": "@every 1h", "reason": "heartbeat",
		"spec": `{"url":"https://hooks.example.net/in","headers":{"Authorization":"Bearer s3cr3t-token"}}`,
	}
}

func TestScheduleCreateIsEngagementBoundAndApproved(t *testing.T) {
	t.Parallel()
	f := newAutonomyFixture(t)
	bound := boundCtx(f.eng.ID)

	// No engagement bound: refused before anything is enqueued.
	if text, isErr := f.call(t, context.Background(), mcp.ToolScheduleCreate, triggerJobArgs()); !isErr || !strings.Contains(text, "start_engagement") {
		t.Fatalf("unbound create must be refused, got %q", text)
	}
	// A foreign engagement id is refused.
	foreign := triggerJobArgs()
	foreign["engagement_id"] = f.other.ID
	if _, isErr := f.call(t, bound, mcp.ToolScheduleCreate, foreign); !isErr {
		t.Fatal("create for another engagement must be refused")
	}

	// Denied: nothing stored. The operator saw the URL but not the header value.
	decided := operatorDecides(t, f.approvals, f.eng.ID, false)
	if _, isErr := f.call(t, bound, mcp.ToolScheduleCreate, triggerJobArgs()); !isErr {
		t.Fatal("denied create must be refused")
	}
	req := <-decided
	raw, _ := json.Marshal(req.Args)
	if !strings.Contains(req.Reason, "https://hooks.example.net/in") || strings.Contains(string(raw)+req.Reason, "s3cr3t") {
		t.Errorf("approval must show the trigger URL but withhold header values: reason=%q args=%s", req.Reason, raw)
	}
	if !strings.Contains(string(raw), "Authorization") {
		t.Errorf("approval should list trigger header names, got %s", raw)
	}
	if n := f.jobCount(t); n != 0 {
		t.Fatalf("denied create stored %d job(s)", n)
	}

	// Approved: stored, bound to the session's engagement.
	decided = operatorDecides(t, f.approvals, f.eng.ID, true)
	if text, isErr := f.call(t, bound, mcp.ToolScheduleCreate, triggerJobArgs()); isErr {
		t.Fatalf("approved create failed: %s", text)
	}
	<-decided
	all, _ := f.jobs.List(context.Background(), false)
	if len(all) != 1 || all[0].EngagementID == nil || *all[0].EngagementID != f.eng.ID {
		t.Fatalf("approved job should belong to engagement %d, got %+v", f.eng.ID, all)
	}
}

func TestScheduleEnableNeedsApprovalDisableDoesNot(t *testing.T) {
	t.Parallel()
	f := newAutonomyFixture(t)
	ctx := context.Background()
	job, err := f.jobs.Create(ctx, pgdb.ScheduledJob{Name: "sweep", Kind: pgdb.JobKindDiscovery, Cron: "@every 1h",
		Spec: json.RawMessage(`{"profile":"quick"}`), EngagementID: &f.eng.ID, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	id := job.ID
	enabled := func() bool {
		j, err := f.jobs.Get(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return j.Enabled
	}

	if text, isErr := f.call(t, ctx, mcp.ToolScheduleSetEnabled, map[string]interface{}{"id": id, "enabled": false}); isErr || enabled() {
		t.Fatalf("disabling needs no approval, got %q", text)
	}
	decided := operatorDecides(t, f.approvals, f.eng.ID, false)
	if _, isErr := f.call(t, ctx, mcp.ToolScheduleSetEnabled, map[string]interface{}{"id": id, "enabled": true}); !isErr || enabled() {
		t.Fatal("a denied enable must leave the job disabled")
	}
	if req := <-decided; req.EngagementID != f.eng.ID {
		t.Errorf("enable approval attributed to %d, want the job's engagement %d", req.EngagementID, f.eng.ID)
	}
	decided = operatorDecides(t, f.approvals, f.eng.ID, true)
	if text, isErr := f.call(t, ctx, mcp.ToolScheduleSetEnabled, map[string]interface{}{"id": id, "enabled": true}); isErr || !enabled() {
		t.Fatalf("approved enable should enable the job, got %q", text)
	}
	<-decided

	// A legacy job without an engagement cannot be re-enabled at all.
	legacy, err := f.jobs.Create(ctx, pgdb.ScheduledJob{Name: "legacy", Kind: pgdb.JobKindTrigger, Cron: "@every 1h",
		Spec: json.RawMessage(`{"url":"https://example.net"}`)})
	if err != nil {
		t.Fatal(err)
	}
	if text, isErr := f.call(t, ctx, mcp.ToolScheduleSetEnabled, map[string]interface{}{"id": legacy.ID, "enabled": true}); !isErr || !strings.Contains(text, "no engagement") {
		t.Errorf("enabling an engagement-less job must be refused, got %q", text)
	}
	if reqs, _ := f.approvals.List(ctx, "", f.eng.ID, 50); len(reqs) != 2 {
		t.Errorf("expected exactly the two enable approval requests, got %d", len(reqs))
	}
}
