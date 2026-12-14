package builtin

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"tester-harness/internal/attck/grid"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/detection"
	"tester-harness/internal/events"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"

	"go.uber.org/zap"
)

// recordingSIEM answers detected and keeps the last query it was asked.
type recordingSIEM struct{ last *detection.Query }

func (recordingSIEM) Name() string { return detection.SourceWazuh }

func (r recordingSIEM) Query(_ context.Context, q detection.Query) (detection.Answer, error) {
	*r.last = q
	return detection.Answer{Status: detection.QueryAnswered, CoveredFrom: q.From, CoveredTo: q.To,
		Alerts: []detection.Alert{{Ref: "alert-7", ObservedAt: q.AttemptExecutedAt.Add(time.Second), Exact: true}}}, nil
}

func (f adjudicationFixture) observe(t *testing.T, kind, marker string) pgdb.TechniqueObservation {
	t.Helper()
	finished := time.Now().UTC()
	obs, err := f.observations.Upsert(f.ctx, pgdb.ObserveInput{EngagementID: f.engID, Kind: kind, RefID: time.Now().UnixNano(),
		ATTCKTechniqueID: "T1053.003", Asset: "box-a", Marker: marker, StartedAt: finished.Add(-time.Minute), FinishedAt: &finished})
	if err != nil {
		t.Fatal(err)
	}
	return obs
}

func callAdjudicate(t *testing.T, srv *mcp.Server, args map[string]any) (pgdb.DetectionResult, string) {
	t.Helper()
	res, _, err := srv.CallTool(context.Background(), mcp.ToolAdjudicate, args)
	if err != nil {
		t.Fatalf("adjudicate: %v", err)
	}
	if res.IsError {
		return pgdb.DetectionResult{}, res.Content[0].Text
	}
	var out pgdb.DetectionResult
	if err := json.Unmarshal([]byte(res.Content[0].Text), &out); err != nil {
		t.Fatalf("parse %q: %v", res.Content[0].Text, err)
	}
	return out, ""
}

func TestAdjudicateBeaconObservationMatchesItsMarker(t *testing.T) {
	t.Parallel()
	f := newAdjudicationFixture(t)
	var q detection.Query
	srv := f.server(recordingSIEM{last: &q})

	beacon := f.observe(t, pgdb.ObservationKindBeaconTest, "marker-1")
	got, msg := callAdjudicate(t, srv, map[string]any{"observation_id": beacon.ID})
	if msg != "" || got.Verdict != detection.VerdictDetected || got.ObservationID != beacon.ID || got.ExploitAttemptID != 0 {
		t.Fatalf("beacon verdict = %+v (%q), want detected on observation %d with no attempt", got, msg, beacon.ID)
	}
	if !q.SaltPlanted || q.CorrelationSalt != "marker-1" || q.Asset != "box-a" || !q.To.After(beacon.FinishedAt.Add(time.Minute)) {
		t.Errorf("beacon query = %+v, want the planted marker, the box and a window past the test's end", q)
	}

	byTest, msg := callAdjudicate(t, srv, map[string]any{"test_id": beacon.RefID})
	if msg != "" || byTest.ObservationID != beacon.ID {
		t.Errorf("by test id = %+v (%q), want observation %d", byTest, msg, beacon.ID)
	}

	run := f.observe(t, pgdb.ObservationKindToolRun, "")
	if _, msg := callAdjudicate(t, srv, map[string]any{"observation_id": run.ID}); msg != "" {
		t.Fatalf("tool run: %s", msg)
	}
	if q.SaltPlanted {
		t.Error("a tool run carries no marker, so nothing was planted")
	}
}

func TestAdjudicateRoutesAttempts(t *testing.T) {
	t.Parallel()
	f := newAdjudicationFixture(t)
	srv := f.server(nil)

	attID := f.attempt(t)
	byAttempt, msg := callAdjudicate(t, srv, map[string]any{"attempt_id": attID, "detected": false})
	if msg != "" || byAttempt.ExploitAttemptID != attID || byAttempt.Verdict != detection.VerdictMissed {
		t.Fatalf("by attempt = %+v (%q)", byAttempt, msg)
	}
	byObs, msg := callAdjudicate(t, srv, map[string]any{"observation_id": byAttempt.ObservationID, "detected": true, "alert_ref": "a-1"})
	if msg != "" || byObs.ExploitAttemptID != attID || byObs.Verdict != detection.VerdictDetected {
		t.Fatalf("attempt observation = %+v (%q), want it routed through the attempt", byObs, msg)
	}
}

func TestAdjudicateRefusals(t *testing.T) {
	t.Parallel()
	f := newAdjudicationFixture(t)
	srv := f.server(nil)
	for _, c := range []struct {
		args map[string]any
		want string
	}{
		{map[string]any{"detected": false}, "exactly one"},
		{map[string]any{"observation_id": 1, "attempt_id": 1, "detected": false}, "exactly one"},
		{map[string]any{"observation_id": -1, "detected": false}, "exactly one"},
		{map[string]any{"observation_id": 999999, "detected": false}, "no observation"},
		{map[string]any{"test_id": 999999, "detected": false}, "no observation"},
		{map[string]any{"test_id": 0, "detected": false}, "exactly one"},
		{map[string]any{"attempt_id": 999999, "detected": false}, ""},
		{map[string]any{"observation_id": 1}, "detected"},
	} {
		_, msg := callAdjudicate(t, srv, c.args)
		if msg == "" || !strings.Contains(strings.ToLower(msg), c.want) {
			t.Errorf("%v: error %q, want one mentioning %q", c.args, msg, c.want)
		}
	}
	bare := mcp.NewServer(zap.NewNop())
	registerDetectionTools(detectionDeps{server: bare})
	if _, msg := callAdjudicate(t, bare, map[string]any{"observation_id": 1}); !strings.Contains(msg, "Postgres") {
		t.Errorf("no stores: %q", msg)
	}
	if _, err := adjudicateObservation(f.ctx, nil, detection.Manual{}, pgdb.TechniqueObservation{}, "op"); err == nil {
		t.Error("nil store must be an error")
	}
	if _, err := adjudicateObservation(f.ctx, f.results, nil, pgdb.TechniqueObservation{}, "op"); err == nil {
		t.Error("nil source must be an error")
	}
	// A store failure surfaces as a tool error, not a crash.
	f.pool.Close()
	if _, msg := callAdjudicate(t, srv, map[string]any{"observation_id": 1, "detected": false}); msg == "" {
		t.Error("closed pool: want an error result")
	}
}

func TestAdjudicateObservationStoreFailure(t *testing.T) {
	t.Parallel()
	f := newAdjudicationFixture(t)
	srv := f.server(nil)
	beacon := f.observe(t, pgdb.ObservationKindBeaconTest, "m")
	if _, err := f.pool.Exec(f.ctx, `DROP TABLE harness.detection_results CASCADE`); err != nil {
		t.Fatal(err)
	}
	if _, msg := callAdjudicate(t, srv, map[string]any{"observation_id": beacon.ID, "detected": false}); msg == "" {
		t.Error("record failure: want an error result")
	}
	attID := f.attempt(t)
	if _, msg := callAdjudicate(t, srv, map[string]any{"attempt_id": attID, "detected": false}); msg == "" {
		t.Error("attempt record failure: want an error result")
	}
}

func TestCoverageGridTool(t *testing.T) {
	t.Parallel()
	f := newAdjudicationFixture(t)
	beacon := f.observe(t, pgdb.ObservationKindBeaconTest, "m")
	srv := mcp.NewServer(zap.NewNop())
	registerCoverageGridTool(srv, grid.Stores{Observations: f.observations, Detections: f.results}, nil)

	call := func(ctx context.Context, args map[string]any) (grid.Grid, string) {
		t.Helper()
		res, _, err := srv.CallTool(ctx, mcp.ToolCoverageGrid, args)
		if err != nil {
			t.Fatal(err)
		}
		if res.IsError {
			return grid.Grid{}, res.Content[0].Text
		}
		var g grid.Grid
		if err := json.Unmarshal([]byte(res.Content[0].Text), &g); err != nil {
			t.Fatal(err)
		}
		return g, ""
	}
	if _, msg := call(f.ctx, nil); !strings.Contains(msg, "engagement_id") {
		t.Errorf("unbound without id: %q", msg)
	}
	bound, err := sandbox.BindEngagement(f.ctx, f.engID, "", "", nil, sandbox.EngagementState{})
	if err != nil {
		t.Fatal(err)
	}
	g, msg := call(bound, nil)
	if msg != "" || g.EngagementID != f.engID {
		t.Fatalf("bound grid = %d (%q)", g.EngagementID, msg)
	}
	var charted bool
	for _, c := range g.Cells {
		charted = charted || (len(c.ObservationIDs) == 1 && c.ObservationIDs[0] == beacon.ID)
	}
	if !charted {
		t.Errorf("beacon observation %d not charted: %+v", beacon.ID, g.Cells)
	}
	if g, _ := call(f.ctx, map[string]any{"engagement_id": f.engID}); g.EngagementID != f.engID {
		t.Errorf("explicit id grid = %d", g.EngagementID)
	}

	noDB := mcp.NewServer(zap.NewNop())
	registerCoverageGridTool(noDB, grid.Stores{}, zap.NewNop())
	registerCoverageGridTool(nil, grid.Stores{}, nil)
	res, _, _ := noDB.CallTool(f.ctx, mcp.ToolCoverageGrid, map[string]any{"engagement_id": 1})
	if !res.IsError || !strings.Contains(res.Content[0].Text, "Postgres") {
		t.Errorf("no store: %+v", res)
	}
}

// Every verdict is a detection_adjudicated event; a manual verdict is
// attributed to the operator named only when the operator made the call.
func TestAdjudicationIsRecordedAndAttributed(t *testing.T) {
	t.Parallel()
	f := newAdjudicationFixture(t)
	bus := &captureBus{}
	srv := mcp.NewServer(zap.NewNop())
	registerDetectionTools(detectionDeps{server: srv, attempts: f.attempts, results: f.results, observations: f.observations, bus: bus})
	beacon := f.observe(t, pgdb.ObservationKindBeaconTest, "m")
	args := map[string]any{"observation_id": beacon.ID, "detected": true, "alert_ref": "a-1", "adjudicated_by": "alice"}

	by := func(res *toolapi.ToolResult) string {
		t.Helper()
		var out pgdb.DetectionResult
		if err := json.Unmarshal([]byte(res.Content[0].Text), &out); err != nil {
			t.Fatalf("%v: %s", err, res.Content[0].Text)
		}
		return out.AdjudicatedBy
	}
	res, _, err := srv.CallTool(f.ctx, mcp.ToolAdjudicate, args)
	if err != nil || res.IsError || by(res) != "operator" {
		t.Fatalf("an agent cannot claim an operator's name: %v %+v", err, res)
	}
	if ev := bus.last(); ev.Type != events.TypeDetectionAdjudicated || ev.Source != events.SourceAgent || ev.Payload["kind"] != pgdb.ObservationKindBeaconTest {
		t.Errorf("agent verdict event = %+v", ev)
	}
	res, _, err = srv.CallToolAsOperator(f.ctx, mcp.ToolAdjudicate, args)
	if err != nil || res.IsError || by(res) != "alice" {
		t.Fatalf("operator verdict = %v %+v", err, res)
	}
	if ev := bus.last(); ev.Source != events.SourceOperator || ev.Payload["adjudicated_by"] != "alice" || ev.Payload["verdict"] != "detected" {
		t.Errorf("operator verdict event = %+v", ev)
	}
	att := f.attempt(t)
	for _, tool := range []string{mcp.ToolAdjudicate, mcp.ToolAdjudicateAttempt} {
		if res, _, _ := srv.CallTool(f.ctx, tool, map[string]any{"attempt_id": att, "detected": false}); res.IsError {
			t.Fatalf("%s: %s", tool, res.Content[0].Text)
		}
		if ev := bus.last(); ev.Payload["kind"] != pgdb.ObservationKindExploitAttempt {
			t.Errorf("%s event = %+v", tool, ev)
		}
	}
}
