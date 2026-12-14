package scheduler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/mcp"
	"tester-harness/internal/toolapi"
)

// fakeBeacons stands in for the beacon and adjudication tools: deploy numbers
// tests, adjudicate answers from verdicts by test id, teardown records ids.
type fakeBeacons struct {
	mu        sync.Mutex
	next      int64
	verdicts  map[int64]string
	tornDown  []int64
	adjudged  []map[string]any
	onDeploy  func()
	badResult bool
}

func (b *fakeBeacons) server() *mcp.Server {
	srv := mcp.NewServer(zap.NewNop())
	srv.SetUntrustedBoundary(true)
	srv.RegisterTool(toolapi.Tool{Name: "beacon_test_deploy"}, func(_ context.Context, args map[string]any) (*toolapi.ToolResult, error) {
		if args["box"] == "bad-box" {
			return textResult("Unknown box \"bad-box\".", true), nil
		}
		if b.onDeploy != nil {
			b.onDeploy()
		}
		b.mu.Lock()
		defer b.mu.Unlock()
		b.next++
		return textResult(fmt.Sprintf("Deployed persistence test #%d (%s) on box %q.", b.next, args["technique"], args["box"]), false), nil
	})
	srv.RegisterTool(toolapi.Tool{Name: mcp.ToolAdjudicate}, func(_ context.Context, args map[string]any) (*toolapi.ToolResult, error) {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.adjudged = append(b.adjudged, args)
		if b.badResult {
			return textResult("not json", false), nil
		}
		id := int64(args["test_id"].(float64))
		latency := int64(1500)
		out, _ := json.Marshal(pgdb.DetectionResult{ObservationID: 100 + id, ATTCKTechniqueID: "T1053.003",
			Verdict: b.verdicts[id], MatchBasis: "marker", RuleID: "r-1", DetectionLatencyMS: &latency})
		return textResult(string(out), false), nil
	})
	srv.RegisterTool(toolapi.Tool{Name: "beacon_test_teardown"}, func(_ context.Context, args map[string]any) (*toolapi.ToolResult, error) {
		b.mu.Lock()
		defer b.mu.Unlock()
		id := int64(args["test_id"].(float64))
		b.tornDown = append(b.tornDown, id)
		if id == 2 {
			return textResult("Teardown reported a problem", true), nil
		}
		return textResult("torn down", false), nil
	})
	return srv
}

func (f pgFixture) validationScheduler(t *testing.T, b *fakeBeacons) (*Scheduler, pgdb.Engagement) {
	t.Helper()
	s := New(f.jobs, f.runs, b.server(), nil, nil, nil, nil)
	s.SetEngagements(f.engagements)
	s.SetValidationRuns(pgdb.NewValidationRuns(f.pool))
	s.SetValidationRuns(nil) // a nil store leaves the configured one
	s.sleep = func(context.Context, time.Duration) error { return nil }
	return s, f.engagement(t, "validate.example.com", `{}`)
}

func TestValidationJobDeploysAdjudicatesAndTearsDown(t *testing.T) {
	t.Parallel()
	f := newPGFixture(t)
	b := &fakeBeacons{verdicts: map[int64]string{1: "detected", 2: "missed", 3: "partial", 4: "unknown"}}
	s, eng := f.validationScheduler(t, b)
	job := f.job(t, pgdb.ScheduledJob{Kind: pgdb.JobKindValidation, EngagementID: &eng.ID, Enabled: true,
		Spec: json.RawMessage(`{"techniques":["linux-cron-beacon","linux-bashrc-beacon"],"boxes":["box-a","box-b","bad-box"],
			"listener":"https://oast.example.com/x","source":"wazuh","ttl_minutes":30}`)})

	s.runJob(context.Background(), job)

	run := f.onlyRun(t, job.ID)
	if run.Status != pgdb.JobRunPartial || !strings.Contains(run.Summary, "6 pairs — 2 detected, 1 missed, 1 unknown, 2 error") {
		t.Fatalf("run = %s %q", run.Status, run.Summary)
	}
	var out struct {
		RunID   int64            `json:"validation_run_id"`
		Results []validationPair `json:"results"`
	}
	if err := json.Unmarshal(run.Output, &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Results) != 6 || out.Results[1].TeardownError == "" || out.Results[2].Error == "" {
		t.Errorf("results = %+v, want 6 with test 2's teardown failure and bad-box's deploy error", out.Results)
	}
	if len(b.tornDown) != 4 {
		t.Errorf("torn down %v, want every deployed test", b.tornDown)
	}
	if b.adjudged[0]["source"] != "wazuh" {
		t.Errorf("adjudicate args = %v, want the spec's source", b.adjudged[0])
	}

	stored, err := pgdb.NewValidationRuns(f.pool).Results(context.Background(), out.RunID)
	if err != nil || len(stored) != 6 {
		t.Fatalf("stored results = %d (%v)", len(stored), err)
	}
	got := map[string]string{}
	for _, r := range stored {
		got[r.TechniqueID+"/"+r.Box] = r.Verdict
	}
	want := map[string]string{"linux-cron-beacon/box-a": "detected", "linux-cron-beacon/box-b": "missed",
		"linux-cron-beacon/bad-box": "error", "linux-bashrc-beacon/box-a": "detected", "linux-bashrc-beacon/box-b": "unknown"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	runs, err := pgdb.NewValidationRuns(f.pool).RunsForJob(context.Background(), job.ID, 5)
	if err != nil || len(runs) != 1 || runs[0].Status != pgdb.ValidationStatusPartial || runs[0].FinishedAt == nil {
		t.Errorf("validation runs = %+v (%v)", runs, err)
	}
}

func TestValidationTearsDownWhenAStepFails(t *testing.T) {
	t.Parallel()
	f := newPGFixture(t)
	b := &fakeBeacons{badResult: true}
	s, eng := f.validationScheduler(t, b)
	spec := json.RawMessage(`{"techniques":["linux-cron-beacon"],"boxes":["box-a"]}`)
	job := pgdb.ScheduledJob{Kind: pgdb.JobKindValidation, EngagementID: &eng.ID, Spec: spec}

	status, summary, _ := s.runValidation(context.Background(), job, f.jobRun(t, eng.ID))
	if status != pgdb.JobRunError || !strings.Contains(summary, "1 error") || len(b.tornDown) != 1 {
		t.Errorf("unreadable adjudication = %s %q, torn down %v", status, summary, b.tornDown)
	}

	b.badResult = false
	s.sleep = func(context.Context, time.Duration) error { return context.DeadlineExceeded }
	_, _, out := s.runValidation(context.Background(), job, f.jobRun(t, eng.ID))
	if !strings.Contains(string(out), "settle") || len(b.tornDown) != 2 || len(b.adjudged) != 1 {
		t.Errorf("settle timeout = %s, torn down %v, adjudged %d", out, b.tornDown, len(b.adjudged))
	}
}

func TestValidationStoreFailures(t *testing.T) {
	t.Parallel()
	f := newPGFixture(t)
	b := &fakeBeacons{verdicts: map[int64]string{1: "detected"}}
	s, eng := f.validationScheduler(t, b)
	b.onDeploy = func() {
		if _, err := f.pool.Exec(context.Background(), `DROP TABLE harness.validation_results, harness.validation_runs`); err != nil {
			t.Error(err)
		}
	}
	job := pgdb.ScheduledJob{Kind: pgdb.JobKindValidation, EngagementID: &eng.ID,
		Spec: json.RawMessage(`{"techniques":["linux-cron-beacon"],"boxes":["box-a"]}`)}
	status, summary, out := s.runValidation(context.Background(), job, f.jobRun(t, eng.ID))
	if status != pgdb.JobRunError || !strings.Contains(summary, "1 error") || !strings.Contains(string(out), "record validation result") {
		t.Errorf("store gone mid-run = %s %q %s", status, summary, out)
	}
	if _, msg, _ := s.runValidation(context.Background(), job, 1); !strings.Contains(msg, "validation run") {
		t.Errorf("start without the table = %q", msg)
	}
}

func TestValidationRefusals(t *testing.T) {
	t.Parallel()
	eng := int64(1)
	job := func(spec string) pgdb.ScheduledJob {
		return pgdb.ScheduledJob{Kind: pgdb.JobKindValidation, EngagementID: &eng, Spec: json.RawMessage(spec)}
	}
	bare := New(nil, nil, nil, nil, nil, nil, nil)
	if _, msg, _ := bare.runValidation(context.Background(), job(`{}`), 1); !strings.Contains(msg, "validation store") {
		t.Errorf("unconfigured = %q", msg)
	}
	s := New(nil, nil, mcp.NewServer(zap.NewNop()), nil, nil, nil, nil)
	s.validations = &pgdb.ValidationRuns{}
	s.engagements = fakeEngagements{err: errors.New("db down")}
	many := `{"techniques":[` + strings.Repeat(`"t",`, maxValidationPairs) + `"t"],"boxes":["b"]}`
	for spec, want := range map[string]string{
		`{"techniques":`:                     "invalid validation spec",
		`{"boxes":["b"]}`:                    "not 0",
		many:                                 fmt.Sprintf("not %d", maxValidationPairs+1),
		`{"techniques":["t"],"boxes":["b"]}`: "db down",
	} {
		if _, msg, _ := s.runValidation(context.Background(), job(spec), 1); !strings.Contains(msg, want) {
			t.Errorf("%s: %q, want %q", spec, msg, want)
		}
	}
}

func TestValidationHelpers(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{"detected": "detected", "partial": "detected", "missed": "missed", "unknown": "unknown", "": "unknown"} {
		if got := validationVerdict(in); got != want {
			t.Errorf("validationVerdict(%q) = %q, want %q", in, got, want)
		}
	}
	if (validationSpec{}).settle() != defaultSettle || (validationSpec{SettleSeconds: 5}).settle() != 5*time.Second {
		t.Error("settle defaults")
	}
	if (validationSpec{}).timeout() != defaultValidationTimeout || (validationSpec{TimeoutMinutes: 10}).timeout() != 10*time.Minute ||
		(validationSpec{TimeoutMinutes: 100000}).timeout() != maxValidationTimeout {
		t.Error("timeout bounds")
	}
	if err := sleepCtx(context.Background(), time.Millisecond); err != nil {
		t.Errorf("sleep = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := sleepCtx(ctx, time.Hour); err == nil {
		t.Error("a cancelled sleep must end")
	}
	if joinErr("", "b") != "b" || joinErr("a", "b") != "a; b" {
		t.Error("joinErr")
	}
}

func (f pgFixture) jobRun(t *testing.T, engID int64) int64 {
	t.Helper()
	j := f.job(t, pgdb.ScheduledJob{Kind: pgdb.JobKindValidation, EngagementID: &engID, Spec: json.RawMessage(`{}`)})
	id, err := f.runs.Start(context.Background(), j.ID, j.EngagementID)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestValidationPairToolFailures(t *testing.T) {
	t.Parallel()
	torn := 0
	srv := mcp.NewServer(zap.NewNop())
	srv.RegisterTool(toolapi.Tool{Name: "beacon_test_deploy"}, func(_ context.Context, args map[string]any) (*toolapi.ToolResult, error) {
		if args["box"] == "quiet" {
			return textResult("deployed, somehow", false), nil
		}
		return textResult("Deployed persistence test #9.", false), nil
	})
	srv.RegisterTool(toolapi.Tool{Name: "beacon_test_teardown"}, func(context.Context, map[string]any) (*toolapi.ToolResult, error) {
		torn++
		return textResult("ok", false), nil
	})
	s := New(nil, nil, srv, nil, nil, nil, nil)
	s.sleep = func(context.Context, time.Duration) error { return nil }
	ctx := context.Background()

	if p := s.validatePair(ctx, ctx, validationSpec{}, "t", "quiet"); !strings.Contains(p.Error, "no test id") || torn != 0 {
		t.Errorf("deploy without an id = %+v, torn %d", p, torn)
	}
	// No adjudicate tool is registered: the call itself fails, and the test is still torn down.
	if p := s.validatePair(ctx, ctx, validationSpec{}, "t", "box"); !strings.Contains(p.Error, "adjudicate") || torn != 1 {
		t.Errorf("adjudicate missing = %+v, torn %d", p, torn)
	}
}
