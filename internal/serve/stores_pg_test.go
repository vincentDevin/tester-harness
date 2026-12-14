package serve

import (
	"context"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/evidence"
	"tester-harness/internal/redact"
	"tester-harness/internal/testkit/pgtest"
	"tester-harness/internal/toolapi"
)

func openPool(t *testing.T) *pgdb.Pool {
	t.Helper()
	dsn := pgtest.Acquire(t)
	pool, err := pgdb.New(context.Background(), dsn, zap.NewNop())
	if err != nil {
		t.Fatalf("open pool: %v", err)
	}
	t.Cleanup(pool.Close)
	_ = dsn
	return pool
}

func TestNewExecMonitorWithoutStore(t *testing.T) {
	t.Parallel()
	if m := newExecMonitor(nil, redact.New(nil)); m != nil {
		t.Errorf("no store should leave the server on in-memory bookkeeping, got %T", m)
	}
}

func TestExecMonitorRoundTrip(t *testing.T) {
	t.Parallel()
	pool := openPool(t)

	// A nil redactor stores values as given; stats updates accumulate.
	mon := newExecMonitor(pgdb.NewToolExecutions(pool), nil)
	if mon == nil {
		t.Fatal("a store should yield a monitor")
	}
	end := time.Now().UTC().Truncate(time.Millisecond)
	exec := &toolapi.ToolExecution{
		ID: "exec-1", ToolName: "nmap", Status: "completed",
		Arguments: map[string]any{"target": "app.example.com"},
		Result:    &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: "80/tcp open"}}},
		StartTime: end.Add(-time.Second), EndTime: &end, Duration: time.Second,
	}
	if err := mon.SaveToolExecution(exec); err != nil {
		t.Fatal(err)
	}
	got, err := mon.GetToolExecution("exec-1")
	if err != nil || got.ToolName != "nmap" || got.Status != "completed" {
		t.Fatalf("GetToolExecution = %+v, %v", got, err)
	}
	all, err := mon.LoadToolExecutions()
	if err != nil || len(all) != 1 || all[0].ID != "exec-1" {
		t.Fatalf("LoadToolExecutions = %+v, %v", all, err)
	}
	if _, err := mon.GetToolExecution("missing"); err == nil {
		t.Error("an unknown execution should be an error")
	}

	if err := mon.SaveToolStats("nmap", &toolapi.ToolStats{ToolName: "nmap", TotalCalls: 2, SuccessCalls: 1, FailedCalls: 1}); err != nil {
		t.Fatal(err)
	}
	if err := mon.UpdateToolStats("nmap", 3, 2, 1, &end); err != nil {
		t.Fatal(err)
	}
	stats, err := mon.LoadToolStats()
	if err != nil || stats["nmap"] == nil || stats["nmap"].TotalCalls != 5 || stats["nmap"].SuccessCalls != 3 {
		t.Fatalf("LoadToolStats = %+v, %v", stats["nmap"], err)
	}
}

func TestExecMonitorMasksCredentials(t *testing.T) {
	t.Parallel()
	pool := openPool(t)
	mon := newExecMonitor(pgdb.NewToolExecutions(pool), redact.New(nil))
	exec := &toolapi.ToolExecution{
		ID: "exec-2", ToolName: "curl", Status: "completed", StartTime: time.Now(),
		Arguments: map[string]any{"api_key": "s3cr3t-value"},
		Result:    &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: "key AKIAIOSFODNN7EXAMPLE"}}},
	}
	if err := mon.SaveToolExecution(exec); err != nil {
		t.Fatal(err)
	}
	got, err := mon.GetToolExecution("exec-2")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got.Arguments["api_key"].(string), "s3cr3t") {
		t.Errorf("stored argument not masked: %v", got.Arguments)
	}
	if got.Result != nil && strings.Contains(got.Result.Content[0].Text, "AKIAIOSFODNN7EXAMPLE") {
		t.Errorf("stored result not masked: %q", got.Result.Content[0].Text)
	}
}

func TestSkillStatsAdapterRoundTrip(t *testing.T) {
	t.Parallel()
	pool := openPool(t)
	a := &skillStatsAdapter{store: pgdb.NewSkillStatsStore(pool)}
	last := time.Now().UTC().Truncate(time.Second)

	if err := a.UpdateSkillStats("recon", 3, 2, 1, &last); err != nil {
		t.Fatal(err)
	}
	got, err := a.LoadSkillStats()
	if err != nil {
		t.Fatal(err)
	}
	s := got["recon"]
	if s == nil || s.SkillName != "recon" || s.TotalCalls != 3 || s.SuccessCalls != 2 || s.FailedCalls != 1 || s.LastCallTime == nil {
		t.Fatalf("stats = %+v", s)
	}

	pool.Close()
	if _, err := a.LoadSkillStats(); err == nil {
		t.Error("LoadSkillStats on a closed pool should fail")
	}
	if err := a.UpdateSkillStats("recon", 1, 1, 0, nil); err == nil {
		t.Error("UpdateSkillStats on a closed pool should fail")
	}
}

func TestEvidenceResultsErrors(t *testing.T) {
	t.Parallel()
	pool := openPool(t)
	ctx := context.Background()
	engagements := pgdb.NewEngagements(pool)
	engagements.SetTargets(pgdb.NewTargets(pool))
	eng, err := engagements.Start(ctx, pgdb.Engagement{Name: "e", Target: "app.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	store, err := evidence.New(t.TempDir(), evidence.DefaultMaxBlobBytes, redact.New(nil), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	runs := pgdb.NewToolRuns(pool)
	res := evidenceResults{runs: runs, store: store}

	if _, _, err := res.GetResult(ctx, "unknown"); err == nil || !strings.Contains(err.Error(), "only calls bound to an engagement are stored") {
		t.Errorf("unknown execution: err = %v", err)
	}

	if _, err := runs.Record(ctx, pgdb.RecordToolRunInput{EngagementID: eng.ID, ToolName: "nmap", ExecutionID: "no-output"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := res.GetResult(ctx, "no-output"); err == nil || !strings.Contains(err.Error(), "produced no output") {
		t.Errorf("run without output: err = %v", err)
	}

	missing := strings.Repeat("a", 64)
	if _, err := runs.Record(ctx, pgdb.RecordToolRunInput{EngagementID: eng.ID, ToolName: "nmap", ExecutionID: "lost", StdoutAddress: missing}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := res.GetResult(ctx, "lost"); err == nil {
		t.Error("a run whose blob is gone should be an error")
	}

	ref, err := store.PutString("80/tcp open")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runs.Record(ctx, pgdb.RecordToolRunInput{EngagementID: eng.ID, ToolName: "nmap", ExecutionID: "ok", StdoutAddress: ref.SHA256}); err != nil {
		t.Fatal(err)
	}
	out, meta, err := res.GetResult(ctx, "ok")
	if err != nil || out != "80/tcp open" || meta.ToolName != "nmap" || meta.ExecutionID != "ok" {
		t.Errorf("stored run = %q %+v %v", out, meta, err)
	}

	pool.Close()
	if _, _, err := res.GetResult(ctx, "ok"); err == nil {
		t.Error("a store failure should be returned, not reported as missing output")
	}
}
