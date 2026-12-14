package builtin

import (
	"context"
	"encoding/json"
	"github.com/google/uuid"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/evidence"
	"tester-harness/internal/mcp"
	"tester-harness/internal/redact"
	"tester-harness/internal/testkit/pgtest"
	"tester-harness/internal/toolapi"
)

func TestToolOutputText(t *testing.T) {
	t.Parallel()
	if got := toolOutputText(nil); got != "" {
		t.Errorf("nil exec = %q", got)
	}
	res := &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: "line one"}, {Type: "text"}, {Type: "text", Text: "line two"}}}
	if got := toolOutputText(&toolapi.ToolExecution{Result: res}); got != "line one\nline two\n" {
		t.Errorf("result only = %q", got)
	}
	if got := toolOutputText(&toolapi.ToolExecution{Result: res, Error: "boom"}); got != "line one\nline two\n\n[error] boom\n" {
		t.Errorf("result and error = %q", got)
	}
	if got := toolOutputText(&toolapi.ToolExecution{Error: "boom"}); got != "[error] boom\n" {
		t.Errorf("error only = %q", got)
	}
}

type evidenceRecordFixture struct {
	engs     *pgdb.Engagements
	runs     *pgdb.ToolRuns
	probes   *pgdb.ProtocolProbeResults
	store    *evidence.Store
	pool     *pgdb.Pool
	engID    int64
	targetID uuid.NullUUID
}

func newEvidenceRecordFixture(t *testing.T, maxBlob int64) evidenceRecordFixture {
	t.Helper()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "ev", Target: "app.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	store, err := evidence.New(t.TempDir(), maxBlob, redact.New(nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	return evidenceRecordFixture{engs: engs, runs: pgdb.NewToolRuns(pool), probes: pgdb.NewProtocolProbeResults(pool), store: store, pool: pool, engID: eng.ID, targetID: eng.TargetID}
}

func TestToolRunObserverRecordsTerminalCalls(t *testing.T) {
	t.Parallel()
	f := newEvidenceRecordFixture(t, 16)
	obs := ToolRunObserver(f.store, f.runs, f.probes, redact.New(nil), zap.NewNop())
	exec := func(id, status string) *toolapi.ToolExecution {
		return &toolapi.ToolExecution{
			ID: id, ToolName: "nmap", Status: status, Duration: 1500 * time.Millisecond,
			Arguments: map[string]interface{}{"target": "app.example.com"},
			Result:    &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: strings.Repeat("open port 443\n", 5)}}},
		}
	}

	obs(toolapi.ExecInfo{EngagementID: f.engID})                                             // no exec
	obs(toolapi.ExecInfo{Exec: exec("e-none", events.StatusCompleted)})                      // no engagement
	obs(toolapi.ExecInfo{EngagementID: f.engID, Exec: exec("e-run", events.StatusRunning)})  // not finished
	obs(toolapi.ExecInfo{EngagementID: f.engID, Exec: exec("e-ok", events.StatusCompleted)}) // truncated at 16 bytes
	obs(toolapi.ExecInfo{EngagementID: f.engID, Exec: &toolapi.ToolExecution{ID: "e-fail", ToolName: "nmap", Status: events.StatusFailed, Error: "timeout"}})

	runs, err := f.runs.ListForEngagement(context.Background(), f.engID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 2 {
		t.Fatalf("recorded %d runs, want 2 (only finished, engagement-bound calls)", len(runs))
	}
	byExec := map[string]pgdb.ToolRun{}
	for _, r := range runs {
		byExec[r.ExecutionID] = r
	}
	if ok := byExec["e-ok"]; ok.DurationMS != 1500 || ok.ExitCode == nil || *ok.ExitCode != 0 {
		t.Errorf("completed run = %+v", ok)
	}
	if fail := byExec["e-fail"]; fail.ExitCode == nil || *fail.ExitCode != 1 {
		t.Errorf("failed run = %+v", fail)
	}
}

func TestToolRunObserverRecordsProtocolProbe(t *testing.T) {
	t.Parallel()
	f := newEvidenceRecordFixture(t, 1<<20)
	obs := ToolRunObserver(f.store, f.runs, f.probes, redact.New(nil), zap.NewNop())
	result := `{"target":"app.example.com:443","protocol":"h2","class":"rapid-reset",` +
		`"attempted":512,"completed":512,"server_signal":"goaway","enhance_your_calm":true,` +
		`"limit_observed_at":300,"enforced":true,"verdict":"server enforced a limit (goaway) after 300"}`
	obs(toolapi.ExecInfo{EngagementID: f.engID, Exec: &toolapi.ToolExecution{
		ID: "h2r-1", ToolName: "h2-resilience", Status: events.StatusCompleted,
		Result: &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: result}}},
	}})
	// A non-probe tool leaves no protocol_probe_results row.
	obs(toolapi.ExecInfo{EngagementID: f.engID, Exec: &toolapi.ToolExecution{
		ID: "nmap-1", ToolName: "nmap", Status: events.StatusCompleted,
		Result: &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: "open port 443"}}},
	}})

	got, err := f.probes.ListForEngagement(context.Background(), f.engID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("recorded %d protocol-probe results, want 1 (only the native probe)", len(got))
	}
	r := got[0]
	if r.Tool != "h2-resilience" || r.Class != "rapid-reset" || r.Protocol != "h2" ||
		r.Verdict == "" || r.ExecutionID != "h2r-1" {
		t.Errorf("probe row = %+v", r)
	}
	if r.EvidenceSHA256 == "" {
		t.Error("probe row should cite its evidence document")
	}
	// The detail is the full typed result, so a detection rule can grade the
	// frame-level signals a blob would hide.
	var detail map[string]any
	if err := json.Unmarshal(r.Detail, &detail); err != nil {
		t.Fatalf("detail is not JSON: %v", err)
	}
	if detail["server_signal"] != "goaway" || detail["enhance_your_calm"] != true {
		t.Errorf("detail dropped signal fields: %v", detail)
	}
}

func TestRecordToolRunEvidenceGuardsAndStoreFailure(t *testing.T) {
	t.Parallel()
	f := newEvidenceRecordFixture(t, 0)
	exec := &toolapi.ToolExecution{ID: "g1", ToolName: "nmap", Status: events.StatusCompleted}
	// Nil dependencies are no-ops.
	recordToolRunEvidence(nil, f.runs, f.probes, redact.New(nil), f.engID, exec, "10.0.0.9", 0, zap.NewNop())
	recordToolRunEvidence(f.store, nil, f.probes, redact.New(nil), f.engID, exec, "10.0.0.9", 0, zap.NewNop())
	recordToolRunEvidence(f.store, f.runs, f.probes, redact.New(nil), f.engID, nil, "10.0.0.9", 0, zap.NewNop())
	if runs, _ := f.runs.ListForEngagement(context.Background(), f.engID, 0); len(runs) != 0 {
		t.Fatalf("guards recorded %d runs", len(runs))
	}

	// A run for a missing engagement fails at the store and is only logged.
	recordToolRunEvidence(f.store, f.runs, f.probes, redact.New(nil), f.engID+9999, &toolapi.ToolExecution{
		ID: "g2", ToolName: "nmap", Status: events.StatusCompleted,
		Result: &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: "x"}}},
	}, "10.0.0.9", 0, zap.NewNop())
}

func TestLinkEvidenceToFinding(t *testing.T) {
	t.Parallel()
	f := newEvidenceRecordFixture(t, 0)
	ctx := context.Background()
	lg := zap.NewNop()

	if got := linkEvidenceToFinding(ctx, nil, f.engID, 1, 0, 0, lg); got != 0 {
		t.Errorf("nil runs = %d", got)
	}
	if got := linkEvidenceToFinding(ctx, f.runs, 0, 1, 0, 0, lg); got != 0 {
		t.Errorf("no engagement = %d", got)
	}
	if got := linkEvidenceToFinding(ctx, f.runs, f.engID, 0, 0, 0, lg); got != 0 {
		t.Errorf("no finding = %d", got)
	}
	if got := linkEvidenceToFinding(ctx, f.runs, f.engID, 1, 0, 0, lg); got != 0 {
		t.Errorf("no candidates = %d", got)
	}

	zero := 0
	for _, tool := range []string{"nmap", "nuclei", mcp.ToolGetEngagement} {
		if _, err := f.runs.Record(ctx, pgdb.RecordToolRunInput{EngagementID: f.engID, ToolName: tool, ExitCode: &zero}); err != nil {
			t.Fatal(err)
		}
	}
	findingID, _, err := f.engs.RecordFinding(ctx, pgdb.RecordFindingInput{
		EngagementID: f.engID, Title: "Exposed admin", Severity: "high", Fingerprint: "fp-ev-1",
		TargetID: f.targetID,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Control-plane calls are never evidence; the two recon runs link, default limit and lookback apply.
	if got := linkEvidenceToFinding(ctx, f.runs, f.engID, findingID, 0, 0, lg); got != 2 {
		t.Errorf("linked = %d, want 2", got)
	}
	// A cancelled context surfaces as no candidates rather than a panic.
	dead, cancel := context.WithCancel(ctx)
	cancel()
	if got := linkEvidenceToFinding(dead, f.runs, f.engID, findingID, 5, time.Hour, lg); got != 0 {
		t.Errorf("cancelled ctx = %d", got)
	}
}

func TestEvidenceLinkNote(t *testing.T) {
	t.Parallel()
	if got := evidenceLinkNote(0); !strings.Contains(got, "No tool runs were available") {
		t.Errorf("0 = %q", got)
	}
	if got := evidenceLinkNote(1); !strings.Contains(got, "1 recent tool run was attached") {
		t.Errorf("1 = %q", got)
	}
	if got := evidenceLinkNote(3); !strings.Contains(got, "3 recent tool runs were attached") {
		t.Errorf("3 = %q", got)
	}
	for _, name := range controlPlaneTools() {
		if name == mcp.ToolTmuxSend || name == mcp.ToolTmuxCapture {
			t.Errorf("controlPlaneTools lists %s", name)
		}
	}
}
