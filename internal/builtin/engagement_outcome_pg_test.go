package builtin

import (
	"context"
	"encoding/json"
	"testing"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/execgate"
	"tester-harness/internal/mcp"
	"tester-harness/internal/outcome"
	"tester-harness/internal/testkit/pgtest"

	"go.uber.org/zap"
)

// TestFinishEngagementWritesOutcomeLedger pins the tool's close path end to
// end: finish_engagement writes the engagement's ledger row from its recorded
// findings, campaign and tool runs, with the ATT&CK coverage roll-up the grid
// derives, and announces it.
func TestFinishEngagementWritesOutcomeLedger(t *testing.T) {
	t.Parallel()
	dsn := pgtest.Acquire(t)
	ctx := context.Background()
	pool, err := pgdb.New(ctx, dsn, zap.NewNop())
	if err != nil {
		t.Fatalf("postgres.New: %v", err)
	}
	t.Cleanup(pool.Close)

	bus := &captureBus{}
	srv := mcp.NewServer(zap.NewNop())
	registerEngagementTools(srv, nil, pool, bus, nil, nil, false, false, execgate.OperatorApproval{}, nil, zap.NewNop())

	res, _, err := srv.CallTool(ctx, mcp.ToolStartEngagement,
		map[string]interface{}{"name": "ledger", "target": "ledger.example.com"})
	if err != nil || res.IsError {
		t.Fatalf("start_engagement = (%v, %v)", res, err)
	}
	var started map[string]interface{}
	mustJSONInto(t, res.Content[0].Text, &started)
	engID := int64(started["id"].(float64))

	engagements := pgdb.NewEngagements(pool)
	engagements.SetTargets(pgdb.NewTargets(pool))
	eng, err := engagements.Get(ctx, engID)
	if err != nil {
		t.Fatalf("Get engagement: %v", err)
	}
	if _, _, err := engagements.RecordFinding(ctx, pgdb.RecordFindingInput{
		EngagementID: engID, TargetID: eng.TargetID, Title: "RCE", Severity: "critical", Fingerprint: "fp-rce",
	}); err != nil {
		t.Fatalf("RecordFinding: %v", err)
	}
	if _, err := pgdb.NewCampaignTechniques(pool).Add(ctx, engID, []string{"T1595"}, "recon", "test"); err != nil {
		t.Fatalf("Add campaign: %v", err)
	}
	if _, err := pgdb.NewToolRuns(pool).Record(ctx, pgdb.RecordToolRunInput{
		EngagementID: engID, ToolName: "custom-check", DurationMS: 250,
	}); err != nil {
		t.Fatalf("Record tool run: %v", err)
	}

	res, _, err = srv.CallTool(ctx, mcp.ToolFinishEngagement, map[string]interface{}{"id": engID})
	if err != nil || res.IsError {
		t.Fatalf("finish_engagement = (%v, %v)", res, err)
	}

	var (
		dispositionsJSON, severitiesJSON, coverageJSON, costJSON []byte
		techniques                                               []string
	)
	if err := pool.QueryRow(ctx, `SELECT campaign_techniques, findings_by_disposition, findings_by_severity, coverage, cost
		FROM harness.engagement_outcomes WHERE engagement_id = $1`, engID).Scan(
		&techniques, &dispositionsJSON, &severitiesJSON, &coverageJSON, &costJSON); err != nil {
		t.Fatalf("read ledger: %v", err)
	}
	var dispositions, severities map[string]int
	var coverage outcome.Coverage
	var cost outcome.Cost
	for name, decode := range map[string]error{
		"dispositions": json.Unmarshal(dispositionsJSON, &dispositions),
		"severities":   json.Unmarshal(severitiesJSON, &severities),
		"coverage":     json.Unmarshal(coverageJSON, &coverage),
		"cost":         json.Unmarshal(costJSON, &cost),
	} {
		if decode != nil {
			t.Fatalf("decode %s: %v", name, decode)
		}
	}
	if dispositions["open"] != 1 {
		t.Errorf("dispositions = %v, want the open finding", dispositions)
	}
	if severities["critical"] != 1 {
		t.Errorf("severities = %v, want the critical finding", severities)
	}
	if len(techniques) != 1 || techniques[0] != "T1595" {
		t.Errorf("campaign = %v, want [T1595]", techniques)
	}
	if coverage.Techniques != 1 || coverage.Planned != 1 || coverage.NotAttempted != 1 {
		t.Errorf("coverage = %+v, want the planned, unexercised technique", coverage)
	}
	if cost.ToolCalls != 1 || cost.ToolDurationMS != 250 {
		t.Errorf("cost = %+v, want one call of 250 ms", cost)
	}

	ev := bus.last()
	if ev.Type != events.TypeEngagementOutcome || ev.EngagementID != engID {
		t.Fatalf("last event = %+v, want the engagement's outcome event", ev)
	}
	if ev.Payload["tool_calls"] != 1 || ev.Payload["tool_duration_ms"] != int64(250) {
		t.Errorf("event payload = %v, want the cost object", ev.Payload)
	}
}

// TestEngagementOutcomeTool pins the read tool end to end: engagement_outcome
// returns the stored ledger for a finished engagement, and an error when the
// engagement has no ledger or the id is missing.
func TestEngagementOutcomeTool(t *testing.T) {
	t.Parallel()
	dsn := pgtest.Acquire(t)
	ctx := context.Background()
	pool, err := pgdb.New(ctx, dsn, zap.NewNop())
	if err != nil {
		t.Fatalf("postgres.New: %v", err)
	}
	t.Cleanup(pool.Close)

	bus := &captureBus{}
	srv := mcp.NewServer(zap.NewNop())
	registerEngagementTools(srv, nil, pool, bus, nil, nil, false, false, execgate.OperatorApproval{}, nil, zap.NewNop())

	res, _, err := srv.CallTool(ctx, mcp.ToolStartEngagement,
		map[string]interface{}{"name": "outcome-tool", "target": "outcome-tool.example.com"})
	if err != nil || res.IsError {
		t.Fatalf("start_engagement = (%v, %v)", res, err)
	}
	var started map[string]interface{}
	mustJSONInto(t, res.Content[0].Text, &started)
	engID := int64(started["id"].(float64))

	// Before close there is no ledger: a typed error.
	if res, _, err := srv.CallTool(ctx, mcp.ToolEngagementOutcome, map[string]interface{}{"engagement_id": engID}); err != nil || !res.IsError {
		t.Fatalf("engagement_outcome before close = (%v, %v), want an error", res, err)
	}

	if res, _, err := srv.CallTool(ctx, mcp.ToolFinishEngagement, map[string]interface{}{"id": engID}); err != nil || res.IsError {
		t.Fatalf("finish_engagement = (%v, %v)", res, err)
	}

	res, _, err = srv.CallTool(ctx, mcp.ToolEngagementOutcome, map[string]interface{}{"engagement_id": engID})
	if err != nil || res.IsError {
		t.Fatalf("engagement_outcome = (%v, %v)", res, err)
	}
	var o outcome.Outcome
	mustJSONInto(t, res.Content[0].Text, &o)
	if o.EngagementID != engID || o.Target != "outcome-tool.example.com" {
		t.Errorf("outcome = %+v, want engagement %d on outcome-tool.example.com", o, engID)
	}

	// A missing or non-positive engagement_id is an error.
	if res, _, err := srv.CallTool(ctx, mcp.ToolEngagementOutcome, map[string]interface{}{}); err != nil || !res.IsError {
		t.Errorf("missing engagement_id = (%v, %v), want an error", res, err)
	}
	if res, _, err := srv.CallTool(ctx, mcp.ToolEngagementOutcome, map[string]interface{}{"engagement_id": 0}); err != nil || !res.IsError {
		t.Errorf("non-positive engagement_id = (%v, %v), want an error", res, err)
	}
}
