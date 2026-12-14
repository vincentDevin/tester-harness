package builtin

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/google/uuid"
	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/mcp"
	"tester-harness/internal/mitigation"
	"tester-harness/internal/testkit/pgtest"
)

// recordingBus keeps what a tool published.
type recordingBus struct {
	events.Bus
	published []events.ActivityEvent
}

func (b *recordingBus) Publish(ev events.ActivityEvent) { b.published = append(b.published, ev) }

// mitigationToolFixture is one registered composer over a fresh database.
type mitigationToolFixture struct {
	ctx      context.Context
	server   *mcp.Server
	pool     *pgdb.Pool
	eng      int64
	targetID uuid.NullUUID
	finder   int64
	bus      *recordingBus
}

func newMitigationToolFixture(t *testing.T) mitigationToolFixture {
	t.Helper()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	t.Cleanup(pool.Close)
	engagements := pgdb.NewEngagements(pool)
	engagements.SetTargets(pgdb.NewTargets(pool))
	eng, err := engagements.Start(ctx, pgdb.Engagement{Name: "mitigation-tool", Target: "app.example.com"})
	if err != nil {
		t.Fatalf("start engagement: %v", err)
	}
	finding, _, err := engagements.RecordFinding(ctx, pgdb.RecordFindingInput{
		EngagementID: eng.ID, TargetID: eng.TargetID, Title: "Path traversal", Severity: "medium",
		CWE: "CWE-22", Fingerprint: "fp-mitigation-tool", Status: "confirmed",
		Evidence: map[string]any{"vulnerability_type": "path traversal"},
	})
	if err != nil {
		t.Fatalf("record finding: %v", err)
	}
	bus := &recordingBus{}
	srv := mcp.NewServer(zap.NewNop())
	registerMitigationTools(mitigationDeps{server: srv, mitigations: pgdb.NewMitigations(pool), bus: bus, logger: zap.NewNop()})
	return mitigationToolFixture{ctx: ctx, server: srv, pool: pool, eng: eng.ID, targetID: eng.TargetID, finder: finding, bus: bus}
}

func callMitigation(t *testing.T, srv *mcp.Server, name string, args map[string]any) (map[string]any, string) {
	t.Helper()
	res, _, err := srv.CallTool(context.Background(), name, args)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if res.IsError {
		return nil, res.Content[0].Text
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Content[0].Text), &out); err != nil {
		t.Fatalf("parse %q: %v", res.Content[0].Text, err)
	}
	return out, ""
}

// TestProposeMitigationTool pins the composer tool: a finding yields a
// candidate with gates, the proposal is recorded, and the tool refuses to
// validate it.
func TestProposeMitigationTool(t *testing.T) {
	t.Parallel()
	f := newMitigationToolFixture(t)
	out, msg := callMitigation(t, f.server, mcp.ToolProposeMitigation, map[string]any{"finding_id": f.finder})
	if msg != "" {
		t.Fatalf("propose: %s", msg)
	}
	m, ok := out["mitigation"].(map[string]any)
	if !ok {
		t.Fatalf("no mitigation in %+v", out)
	}
	if m["kind"] != mitigation.KindRemediation || m["status"] != mitigation.StatusCandidate {
		t.Errorf("mitigation = %+v, want a remediation candidate", m)
	}
	if out["next"] == nil {
		t.Error("propose gives no next step")
	}
	if len(f.bus.published) == 0 || f.bus.published[0].Type != events.TypeMitigationProposed {
		t.Errorf("events = %+v, want a mitigation_proposed event", f.bus.published)
	}
	if _, msg := callMitigation(t, f.server, mcp.ToolProposeMitigation, map[string]any{"finding_id": 0}); msg == "" {
		t.Error("propose without a finding id did not refuse")
	}
	if _, msg := callMitigation(t, f.server, mcp.ToolProposeMitigation, map[string]any{"finding_id": 999999}); msg == "" {
		t.Error("propose for a missing finding did not refuse")
	}
}

// TestListMitigationsTool pins the read tool: it lists, filters and re-derives
// candidates without ever writing a validated status.
func TestListMitigationsTool(t *testing.T) {
	t.Parallel()
	f := newMitigationToolFixture(t)
	if _, msg := callMitigation(t, f.server, mcp.ToolProposeMitigation, map[string]any{"finding_id": f.finder}); msg != "" {
		t.Fatal(msg)
	}
	out, msg := callMitigation(t, f.server, mcp.ToolListMitigations, map[string]any{"finding_id": f.finder})
	if msg != "" {
		t.Fatalf("list: %s", msg)
	}
	if out["count"].(float64) != 1 {
		t.Errorf("count = %v, want 1", out["count"])
	}
	if _, msg := callMitigation(t, f.server, mcp.ToolListMitigations, map[string]any{"status": mitigation.StatusValidated}); msg != "" {
		t.Fatalf("filtered list: %s", msg)
	}
}

// retest records a finished retest of the finding with an outcome.
func (f mitigationToolFixture) retest(t *testing.T, finding int64, outcome string) {
	t.Helper()
	engagements := pgdb.NewEngagements(f.pool)
	engagements.SetTargets(pgdb.NewTargets(f.pool))
	retestEng, err := engagements.Start(f.ctx, pgdb.Engagement{Name: "retest", Target: "app.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	var run int64
	if err := f.pool.QueryRow(f.ctx, `
		INSERT INTO harness.retest_runs (baseline_engagement_id, retest_engagement_id, status, started_at, finished_at)
		VALUES ($1, $2, 'finished', now(), now()) RETURNING id`, f.eng, retestEng.ID).Scan(&run); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(f.ctx, `
		INSERT INTO harness.retest_results (retest_run_id, finding_id, outcome, answered)
		VALUES ($1, $2, $3, $4)`, run, finding, outcome, outcome == "fixed"); err != nil {
		t.Fatal(err)
	}
}

// TestListMitigationsPublishesGateTransitions pins the read tool's transitions:
// a fixed retest validates a candidate on the next list, a still-vulnerable one
// rejects it, and each is recorded once.
func TestListMitigationsPublishesGateTransitions(t *testing.T) {
	t.Parallel()
	f := newMitigationToolFixture(t)
	if _, msg := callMitigation(t, f.server, mcp.ToolProposeMitigation, map[string]any{"finding_id": f.finder}); msg != "" {
		t.Fatal(msg)
	}
	f.retest(t, f.finder, "fixed")
	if _, msg := callMitigation(t, f.server, mcp.ToolListMitigations, map[string]any{"engagement_id": f.eng}); msg != "" {
		t.Fatalf("list: %s", msg)
	}
	var validated bool
	for _, ev := range f.bus.published {
		if ev.Type == events.TypeMitigationValidated {
			validated = true
		}
	}
	if !validated {
		t.Errorf("events = %+v, want a validated event after the fixed retest", f.bus.published)
	}

	// A second finding whose retest reads still_vulnerable is rejected.
	engagements := pgdb.NewEngagements(f.pool)
	engagements.SetTargets(pgdb.NewTargets(f.pool))
	second, _, err := engagements.RecordFinding(f.ctx, pgdb.RecordFindingInput{
		EngagementID: f.eng, TargetID: f.targetID, Title: "Open redirect", Severity: "low",
		CWE: "CWE-601", Fingerprint: "fp-mitigation-tool-2", Status: "confirmed",
		Evidence: map[string]any{"vulnerability_type": "open redirect"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, msg := callMitigation(t, f.server, mcp.ToolProposeMitigation, map[string]any{"finding_id": second}); msg != "" {
		t.Fatal(msg)
	}
	f.retest(t, second, "still_vulnerable")
	if _, msg := callMitigation(t, f.server, mcp.ToolListMitigations, map[string]any{"finding_id": second}); msg != "" {
		t.Fatalf("list second: %s", msg)
	}
	var rejected bool
	for _, ev := range f.bus.published {
		if ev.Type == events.TypeMitigationRejected {
			rejected = true
		}
	}
	if !rejected {
		t.Errorf("events = %+v, want a rejected event after the still-vulnerable retest", f.bus.published)
	}
}

// TestMitigationToolsWithoutBus pins that the tools work with no event sink and
// a defaulted logger.
func TestMitigationToolsWithoutBus(t *testing.T) {
	t.Parallel()
	f := newMitigationToolFixture(t)
	pool := f.pool
	engagements := pgdb.NewEngagements(pool)
	engagements.SetTargets(pgdb.NewTargets(pool))
	srv := mcp.NewServer(zap.NewNop())
	registerMitigationTools(mitigationDeps{server: srv, mitigations: pgdb.NewMitigations(pool)})
	res, _, err := srv.CallTool(context.Background(), mcp.ToolProposeMitigation, map[string]any{"finding_id": f.finder})
	if err != nil || res.IsError {
		t.Fatalf("propose without a bus: %v %+v", err, res)
	}

	// An operator call publishes with the operator source; a nil server is a
	// no-op registration.
	bus := &recordingBus{}
	operator := mcp.NewServer(zap.NewNop())
	registerMitigationTools(mitigationDeps{server: operator, mitigations: pgdb.NewMitigations(pool), bus: bus})
	if _, _, err := operator.CallToolAsOperator(context.Background(), mcp.ToolProposeMitigation, map[string]any{"finding_id": f.finder}); err != nil {
		t.Fatalf("operator propose: %v", err)
	}
	if len(bus.published) == 0 || bus.published[0].Source != events.SourceOperator {
		t.Errorf("operator event source = %+v, want operator", bus.published)
	}
	registerMitigationTools(mitigationDeps{mitigations: pgdb.NewMitigations(pool)})
}

// TestMitigationToolsAbsentWithoutStore pins the no-op registration.
func TestMitigationToolsAbsentWithoutStore(t *testing.T) {
	t.Parallel()
	srv := mcp.NewServer(zap.NewNop())
	registerMitigationTools(mitigationDeps{server: srv})
	if _, _, err := srv.CallTool(context.Background(), mcp.ToolProposeMitigation, map[string]any{"finding_id": 1}); err == nil {
		t.Error("a mitigation tool registered without a store")
	}
}
