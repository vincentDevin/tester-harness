package builtin

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/scheduler"
	"tester-harness/internal/testkit/pgtest"
)

func TestValidationRunsTool(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "valruns", Target: "valruns.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	jobs := pgdb.NewScheduledJobs(pool)
	mk := func(kind string) pgdb.ScheduledJob {
		t.Helper()
		j, err := jobs.Create(ctx, pgdb.ScheduledJob{Name: kind, Kind: kind, Cron: "@yearly", EngagementID: &eng.ID, Spec: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		return j
	}
	val, play := mk(pgdb.JobKindValidation), mk(pgdb.JobKindPlaybook)
	store := pgdb.NewValidationRuns(pool)
	jobRun, err := pgdb.NewJobRuns(pool).Start(ctx, val.ID, &eng.ID)
	if err != nil {
		t.Fatal(err)
	}
	run, _ := store.StartRun(ctx, jobRun, eng.ID)
	if err := store.RecordResult(ctx, pgdb.ValidationResult{RunID: run, TechniqueID: "linux-cron-beacon", Box: "web-01", Verdict: "detected"}); err != nil {
		t.Fatal(err)
	}
	_ = store.FinishRun(ctx, run, pgdb.ValidationStatusOK)

	srv := mcp.NewServer(zap.NewNop())
	registerValidationRunsTool(srv, store, jobs, nil)
	call := func(ctx context.Context, args map[string]any) ([]scheduler.ValidationHistory, string) {
		t.Helper()
		res, _, err := srv.CallTool(ctx, mcp.ToolValidationRuns, args)
		if err != nil {
			t.Fatal(err)
		}
		if res.IsError {
			return nil, res.Content[0].Text
		}
		var out struct {
			Jobs []scheduler.ValidationHistory `json:"jobs"`
		}
		if err := json.Unmarshal([]byte(res.Content[0].Text), &out); err != nil {
			t.Fatal(err)
		}
		return out.Jobs, ""
	}

	if h, msg := call(ctx, map[string]any{"job_id": val.ID, "limit": 999}); msg != "" || len(h) != 1 || len(h[0].Runs) != 1 || len(h[0].Drift) != 1 {
		t.Errorf("by job = %+v (%q)", h, msg)
	}
	if h, msg := call(ctx, map[string]any{"engagement_id": eng.ID}); msg != "" || len(h) != 1 || h[0].JobID != val.ID {
		t.Errorf("by engagement = %+v (%q), want only the validation job", h, msg)
	}
	bound, _ := sandbox.BindEngagement(ctx, eng.ID, "", "", nil, sandbox.EngagementState{})
	if h, msg := call(bound, nil); msg != "" || len(h) != 1 {
		t.Errorf("bound = %+v (%q)", h, msg)
	}
	for args, want := range map[string]map[string]any{
		"not a validation job": {"job_id": play.ID},
		"not found":            {"job_id": 999999},
		"bind an engagement":   {},
	} {
		if _, msg := call(ctx, want); !strings.Contains(msg, args) {
			t.Errorf("%v: %q, want %q", want, msg, args)
		}
	}

	bare := mcp.NewServer(zap.NewNop())
	registerValidationRunsTool(bare, nil, nil, zap.NewNop())
	registerValidationRunsTool(nil, nil, nil, nil)
	if res, _, _ := bare.CallTool(ctx, mcp.ToolValidationRuns, nil); !res.IsError || !strings.Contains(res.Content[0].Text, "Postgres") {
		t.Errorf("no stores = %+v", res)
	}

	if _, err := pool.Exec(ctx, `DROP TABLE harness.validation_results`); err != nil {
		t.Fatal(err)
	}
	if _, msg := call(ctx, map[string]any{"job_id": val.ID}); msg == "" {
		t.Error("unreadable history: want an error")
	}
	pool.Close()
	if _, msg := call(ctx, map[string]any{"engagement_id": eng.ID}); msg == "" {
		t.Error("closed pool: want an error")
	}
}
