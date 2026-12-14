package builtin

import (
	"context"
	"strings"
	"testing"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/execgate"
	"tester-harness/internal/mcp"
	"tester-harness/internal/testkit/pgtest"

	"go.uber.org/zap"
)

// TestAutonomyScheduleCRUD exercises schedule_create/list/delete against a real
// Postgres through the MCP server, from a session bound to an engagement with
// an operator approving the create. scheduler and sweeper are nil (the handlers
// guard them: addToLiveSchedule and the delete path both no-op without a live
// scheduler). Skips under -short.
func TestAutonomyScheduleCRUD(t *testing.T) {
	t.Parallel()
	dsn := pgtest.Acquire(t)
	ctx := context.Background()
	pool, err := pgdb.New(ctx, dsn, zap.NewNop())
	if err != nil {
		t.Fatalf("postgres.New: %v", err)
	}
	t.Cleanup(pool.Close)

	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "crud", Target: "crud.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	approvals := pgdb.NewApprovals(pool)

	srv := mcp.NewServer(zap.NewNop())
	registerAutonomyTools(autonomyDeps{
		server:   srv,
		jobs:     pgdb.NewScheduledJobs(pool),
		runs:     pgdb.NewJobRuns(pool),
		approval: execgate.OperatorApproval{Gate: approvals, Timeout: 30 * time.Second, Poll: 20 * time.Millisecond},
		logger:   zap.NewNop(),
	})

	// create (held for, then given, operator approval)
	decided := operatorDecides(t, approvals, eng.ID, true)
	res, _, err := srv.CallTool(boundCtx(eng.ID), mcp.ToolScheduleCreate, map[string]interface{}{
		"name": "nightly recon", "kind": "discovery", "cron": "0 3 * * *",
	})
	<-decided
	if err != nil {
		t.Fatalf("schedule_create: %v", err)
	}
	if res.IsError {
		t.Fatalf("schedule_create IsError: %s", res.Content[0].Text)
	}
	var created map[string]interface{}
	mustJSONInto(t, res.Content[0].Text, &created)
	job, _ := created["job"].(map[string]interface{})
	if job == nil || job["name"] != "nightly recon" || job["kind"] != "discovery" {
		t.Fatalf("schedule_create job = %v, want name/kind set", created)
	}
	id, _ := job["id"].(float64)
	if id <= 0 {
		t.Fatalf("schedule_create returned no positive id: %v", job)
	}

	// list
	res, _, err = srv.CallTool(ctx, mcp.ToolScheduleList, nil)
	if err != nil {
		t.Fatalf("schedule_list: %v", err)
	}
	if res.IsError {
		t.Fatalf("schedule_list IsError: %s", res.Content[0].Text)
	}
	if !strings.Contains(res.Content[0].Text, "nightly recon") {
		t.Errorf("schedule_list missing the created job: %s", res.Content[0].Text)
	}

	// delete
	res, _, err = srv.CallTool(ctx, mcp.ToolScheduleDelete, map[string]interface{}{"id": id})
	if err != nil {
		t.Fatalf("schedule_delete: %v", err)
	}
	if res.IsError {
		t.Fatalf("schedule_delete IsError: %s", res.Content[0].Text)
	}
	var deleted map[string]interface{}
	mustJSONInto(t, res.Content[0].Text, &deleted)
	if deleted["deleted"] != true {
		t.Errorf("schedule_delete = %v, want deleted=true", deleted)
	}
}
