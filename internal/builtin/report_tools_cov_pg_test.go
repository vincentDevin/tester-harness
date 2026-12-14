package builtin

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/evidence"
	"tester-harness/internal/mcp"
	"tester-harness/internal/redact"
	"tester-harness/internal/report"

	"go.uber.org/zap"
)

func TestRegisterReportToolsWithoutServer(t *testing.T) {
	t.Parallel()
	registerReportTools(reportDeps{}) // must not panic
}

func TestRenderReportRefusals(t *testing.T) {
	t.Parallel()
	srv := mcp.NewServer(zap.NewNop())
	registerReportTools(reportDeps{server: srv})
	text, isErr := covACall(t, srv, context.Background(), mcp.ToolRenderReport, map[string]any{"engagement_id": 1})
	if !isErr || !strings.Contains(text, "Postgres") {
		t.Errorf("without a builder = %v %q", isErr, text)
	}

	pool := covAPool(t)
	srv = mcp.NewServer(zap.NewNop())
	registerReportTools(reportDeps{server: srv, builder: report.NewBuilder(covAEngagements(pool), pgdb.NewToolRuns(pool), pgdb.NewAuthorizations(pool))})
	for _, id := range []any{nil, 0, -1, "x"} {
		args := map[string]any{}
		if id != nil {
			args["engagement_id"] = id
		}
		if text, isErr := covACall(t, srv, context.Background(), mcp.ToolRenderReport, args); !isErr || !strings.Contains(text, "Missing or invalid") {
			t.Errorf("engagement_id %v = %v %q", id, isErr, text)
		}
	}
}

func TestRenderReportEvidenceStorage(t *testing.T) {
	t.Parallel()
	pool := covAPool(t)
	eng, err := covAEngagements(pool).Start(context.Background(), pgdb.Engagement{Name: "rep", Target: "rep.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	builder := report.NewBuilder(covAEngagements(pool), pgdb.NewToolRuns(pool), pgdb.NewAuthorizations(pool))
	ctx := context.Background()

	meta := func(store *evidence.Store) map[string]any {
		t.Helper()
		srv := mcp.NewServer(zap.NewNop())
		registerReportTools(reportDeps{server: srv, builder: builder, evidence: store, logger: zap.NewNop()})
		res, _, err := srv.CallTool(ctx, mcp.ToolRenderReport, map[string]any{
			"engagement_id": eng.ID,
			"narrative":     map[string]any{"conclusion": "done", "edited": true, "model": "example-model"},
		})
		if err != nil || res.IsError || len(res.Content) != 2 {
			t.Fatalf("render = %+v, %v", res, err)
		}
		if !strings.Contains(res.Content[0].Text, "done") {
			t.Errorf("narrative conclusion missing from the report")
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(res.Content[1].Text), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}

	// No evidence store: the report is still returned, just not stored.
	if m := meta(nil); m["evidence_address"] != nil {
		t.Errorf("unstored report metadata = %v", m)
	}

	// A blob cap smaller than the report truncates the stored copy and says so.
	small, err := evidence.New(t.TempDir(), 64, redact.New(nil), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	if m := meta(small); m["evidence_address"] == nil || m["evidence_truncated"] != true {
		t.Errorf("capped report metadata = %v, want an address and a truncation flag", m)
	}
}

func TestNarrativeArgIgnoresNonObjects(t *testing.T) {
	t.Parallel()
	if got := narrativeArg("prose"); got != (report.Narrative{}) {
		t.Errorf("narrativeArg(string) = %+v, want zero", got)
	}
	got := narrativeArg(map[string]any{"executive_summary": "s", "methodology": "m", "conclusion": "c", "model": "x", "edited": "true"})
	if got.ExecutiveSummary != "s" || got.Methodology != "m" || got.Conclusion != "c" || got.Model != "x" || !got.Edited {
		t.Errorf("narrativeArg = %+v", got)
	}
}
