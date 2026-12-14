package builtin

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/evidence"
	"tester-harness/internal/mcp"
	"tester-harness/internal/redact"
	"tester-harness/internal/report"
	"tester-harness/internal/testkit/pgtest"
	"tester-harness/internal/toolapi"

	"go.uber.org/zap"
)

func TestRenderReportTool(t *testing.T) {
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
	baseline, err := engs.Start(ctx, pgdb.Engagement{Name: "q1-baseline", Target: "app.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatalf("start baseline: %v", err)
	}
	current, err := engs.Start(ctx, pgdb.Engagement{Name: "q2-retest", Target: "app.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatalf("start current: %v", err)
	}

	store, err := evidence.New(t.TempDir(), evidence.DefaultMaxBlobBytes, redact.New(nil), zap.NewNop())
	if err != nil {
		t.Fatalf("evidence store: %v", err)
	}
	srv := mcp.NewServer(zap.NewNop())
	registerReportTools(reportDeps{
		server:   srv,
		builder:  report.NewBuilder(engs, pgdb.NewToolRuns(pool), pgdb.NewAuthorizations(pool)),
		evidence: store,
		index:    pgdb.NewEvidenceIndex(pool),
	})

	call := func(args map[string]any) *toolapi.ToolResult {
		t.Helper()
		res, _, err := srv.CallTool(ctx, mcp.ToolRenderReport, args)
		if err != nil {
			t.Fatalf("render_report: %v", err)
		}
		return res
	}

	md := call(map[string]any{
		"engagement_id": current.ID,
		"narrative":     map[string]any{"executive_summary": "No critical issues were found.", "model": "example-model"},
	})
	if md.IsError || len(md.Content) != 2 {
		t.Fatalf("markdown render = %+v, want two content items", md)
	}
	text := md.Content[0].Text
	for _, want := range []string{current.Name, "No critical issues were found.", "example-model"} {
		if !strings.Contains(text, want) {
			t.Errorf("markdown report missing %q", want)
		}
	}
	var meta struct {
		Format  string `json:"format"`
		Profile string `json:"profile"`
		Address string `json:"evidence_address"`
		Bytes   int    `json:"bytes"`
	}
	if err := json.Unmarshal([]byte(md.Content[1].Text), &meta); err != nil {
		t.Fatalf("parse metadata %q: %v", md.Content[1].Text, err)
	}
	if meta.Format != report.FormatMarkdown || meta.Profile != report.ProfileTechnical || meta.Bytes != len(text) || meta.Address == "" {
		t.Errorf("metadata = %+v, want markdown, technical, %d bytes, an evidence address", meta, len(text))
	}
	if blob, err := store.Get(meta.Address); err != nil || string(blob) != text {
		t.Errorf("evidence blob at %s = (%d bytes, %v), want the rendered report", meta.Address, len(blob), err)
	}
	var kind, mediaType string
	if err := pool.QueryRow(ctx, `SELECT r.kind, b.media_type FROM harness.evidence_refs r JOIN harness.evidence_blobs b USING (sha256)
		WHERE r.sha256 = $1 AND r.ref_table = 'engagements' AND r.ref_id = $2`, strings.TrimPrefix(meta.Address, "sha256:"), strconv.FormatInt(current.ID, 10)).
		Scan(&kind, &mediaType); err != nil || kind != pgdb.EvidenceKindReport || mediaType != "text/markdown" {
		t.Errorf("the rendered report must be indexed under its engagement: %q %q %v", kind, mediaType, err)
	}

	js := call(map[string]any{"engagement_id": current.ID, "format": "json"})
	var doc map[string]any
	if js.IsError || json.Unmarshal([]byte(js.Content[0].Text), &doc) != nil || doc["report"] == nil {
		t.Errorf("json render = %+v, want a JSON document with a report key", js)
	}

	retest := call(map[string]any{"engagement_id": current.ID, "baseline_engagement_id": baseline.ID})
	if retest.IsError || !strings.Contains(strings.ToLower(retest.Content[0].Text), "retest") ||
		!strings.Contains(retest.Content[0].Text, baseline.Name) {
		t.Errorf("retest render did not reference the baseline: %+v", retest)
	}

	exec := call(map[string]any{"engagement_id": current.ID, "profile": " Exec "})
	if exec.IsError || !strings.Contains(exec.Content[0].Text, "## Act now") || strings.Contains(exec.Content[0].Text, "## Evidence appendix") ||
		!strings.Contains(exec.Content[1].Text, `"profile":"exec"`) {
		t.Errorf("exec render = %+v, want the exec profile, recorded as such", exec)
	}
	if res := call(map[string]any{"engagement_id": current.ID, "profile": "board"}); !res.IsError ||
		!strings.Contains(res.Content[0].Text, "unknown profile") || !strings.Contains(res.Content[0].Text, report.ProfileExec) {
		t.Errorf("board: want an unknown-profile error naming the profiles, got %+v", res)
	}
	if res := call(map[string]any{"engagement_id": 999999}); !res.IsError {
		t.Error("unknown engagement: want an error result")
	}
	if res := call(map[string]any{"engagement_id": current.ID, "format": "pdf"}); !res.IsError ||
		!strings.Contains(res.Content[0].Text, "unsupported format") {
		t.Errorf("pdf: want an unsupported-format error, got %+v", res)
	}

	// The bounty profile reports one finding, named by finding_id.
	fid, _, err := engs.RecordFinding(ctx, pgdb.RecordFindingInput{EngagementID: current.ID, TargetID: current.TargetID,
		Title: "Open redirect in login", Severity: "LOW", Fingerprint: "fp-redirect"})
	if err != nil {
		t.Fatal(err)
	}
	adv := call(map[string]any{"engagement_id": current.ID, "profile": "disclosure", "credits": "The example.org team",
		"timeline": []any{map[string]any{"date": "2026-03-16", "event": "Reported to the vendor"}}})
	if adv.IsError || !strings.Contains(adv.Content[0].Text, "| 2026-03-16 | Reported to the vendor |") ||
		!strings.Contains(adv.Content[0].Text, "The example.org team") || !strings.Contains(adv.Content[0].Text, "# Security advisory") {
		t.Errorf("disclosure render = %+v", adv)
	}
	if tk := call(map[string]any{"engagement_id": current.ID, "profile": "ticket", "finding_id": fid}); tk.IsError ||
		!strings.Contains(tk.Content[0].Text, "## Remediation") {
		t.Errorf("ticket render = %+v", tk)
	}
	sub := call(map[string]any{"engagement_id": current.ID, "profile": "bounty", "finding_id": fid})
	if sub.IsError || !strings.Contains(sub.Content[0].Text, "# Open redirect in login") ||
		!strings.Contains(sub.Content[0].Text, "## Before submitting") {
		t.Errorf("bounty render = %+v", sub)
	}
	for _, c := range []struct {
		args map[string]any
		want string
	}{
		{map[string]any{"profile": "bounty"}, "name it with finding_id"},
		{map[string]any{"finding_id": fid}, "finding_id names one finding"},
		{map[string]any{"profile": "bounty", "finding_id": fid, "program_severity": "high"}, "not a bounty program"},
		{map[string]any{"profile": "bounty", "finding_id": 999999}, "not in engagement"},
		{map[string]any{"profile": "disclosure", "timeline": []any{map[string]any{"date": "March", "event": "x"}}}, "is not YYYY-MM-DD"},
		{map[string]any{"profile": "disclosure", "timeline": []any{"2026-03-16 reported"}}, `date "" is not YYYY-MM-DD`},
		{map[string]any{"withhold_poc": true}, "for the disclosure profile"},
		{map[string]any{"profile": "ticket"}, "name it with finding_id"},
	} {
		c.args["engagement_id"] = current.ID
		if res := call(c.args); !res.IsError || !strings.Contains(res.Content[0].Text, c.want) {
			t.Errorf("%v: want an error saying %q, got %+v", c.args, c.want, res)
		}
	}
}
