package builtin

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"go.uber.org/zap"

	"tester-harness/internal/artifactledger"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/execgate"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
)

func TestCreatedArtifactLedgerTools(t *testing.T) {
	t.Parallel()
	pool := covAPool(t)
	store := pgdb.NewCreatedArtifacts(pool)
	svc := artifactledger.NewService(store, nil, zap.NewNop())
	srv := mcp.NewServer(zap.NewNop())
	registerArtifactLedgerTools(srv, svc, zap.NewNop())
	registerArtifactLedgerTools(nil, nil, nil)

	if text, isErr := covACall(t, srv, context.Background(), mcp.ToolRegisterCreatedArtifact, map[string]any{
		"kind": "token", "label": "api token", "box": "lab-box", "teardown": "rm t", "verify": "test ! -e t",
	}); !isErr || !strings.Contains(text, "No active engagement") {
		t.Errorf("unbound register = %v %q", isErr, text)
	}
	if text, isErr := covACall(t, srv, context.Background(), mcp.ToolListCreatedArtifacts, nil); !isErr || !strings.Contains(text, "No active engagement") {
		t.Errorf("unbound list = %v %q", isErr, text)
	}
	bound, eng := covABound(t, pool, "artifact-tools", "app.example.com", `{"hostnames":["app.example.com"]}`)
	if text, isErr := covACall(t, srv, bound, mcp.ToolListCreatedArtifacts, nil); isErr || !strings.Contains(text, `"items": []`) {
		t.Errorf("empty list = %v %q", isErr, text)
	}
	text, isErr := covACall(t, srv, bound, mcp.ToolRegisterCreatedArtifact, map[string]any{
		"kind": "account", "label": "test account", "box": "lab-box", "target": "app.example.com",
		"locator": "user-1", "teardown": "delete user-1", "verify": "check user-1",
	})
	if isErr {
		t.Fatalf("register = %q", text)
	}
	var rec map[string]any
	if err := json.Unmarshal([]byte(text), &rec); err != nil {
		t.Fatal(err)
	}
	if rec["kind"] != "account" || rec["label"] != "test account" || rec["box"] != "lab-box" ||
		rec["status"] != artifactledger.StatusOutstanding || rec["id"] == nil {
		t.Errorf("recorded = %v", rec)
	}
	// Record a token too so filtering is exercised.
	if text, isErr := covACall(t, srv, bound, mcp.ToolRegisterCreatedArtifact, map[string]any{
		"kind": "token", "label": "api token", "box": "lab-box", "teardown": "revoke t", "verify": "check t",
	}); isErr {
		t.Fatalf("register token = %q", text)
	}
	// Mark the account torn down in the store to exercise the status filter.
	arts, err := svc.ListForEngagement(bound, eng.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(arts) != 2 {
		t.Fatalf("ledger = %+v", arts)
	}
	for _, a := range arts {
		if a.Kind == artifactledger.KindAccount {
			if _, err := store.MarkTornDown(bound, a.ID, "verified removed", a.CreatedAt); err != nil {
				t.Fatal(err)
			}
		}
	}
	if text, isErr := covACall(t, srv, bound, mcp.ToolListCreatedArtifacts, map[string]any{"kind": "token"}); isErr ||
		!strings.Contains(text, "api token") || strings.Contains(text, "test account") {
		t.Errorf("kind filter = %v %q", isErr, text)
	}
	if text, isErr := covACall(t, srv, bound, mcp.ToolListCreatedArtifacts, map[string]any{"status": artifactledger.StatusTornDown}); isErr ||
		!strings.Contains(text, "test account") || strings.Contains(text, "api token") {
		t.Errorf("status filter = %v %q", isErr, text)
	}
	if text, isErr := covACall(t, srv, bound, mcp.ToolRegisterCreatedArtifact, map[string]any{
		"kind": "spaceship", "label": "x", "box": "b", "teardown": "t", "verify": "v",
	}); !isErr || !strings.Contains(text, "unknown artifact kind") {
		t.Errorf("bad kind = %v %q", isErr, text)
	}
	if text, isErr := covACall(t, srv, bound, mcp.ToolRegisterCreatedArtifact, map[string]any{
		"kind": "token", "label": "x", "box": "b", "teardown": "t", "verify": " ",
	}); !isErr || !strings.Contains(text, "verify") {
		t.Errorf("missing verify = %v %q", isErr, text)
	}
	bare := mcp.NewServer(zap.NewNop())
	registerArtifactLedgerTools(bare, nil, zap.NewNop())
	if text, isErr := covACall(t, bare, bound, mcp.ToolRegisterCreatedArtifact, map[string]any{}); !isErr || !strings.Contains(text, "requires Postgres") {
		t.Errorf("nil service register = %v %q", isErr, text)
	}
	if text, isErr := covACall(t, bare, bound, mcp.ToolListCreatedArtifacts, nil); !isErr || !strings.Contains(text, "requires Postgres") {
		t.Errorf("nil service list = %v %q", isErr, text)
	}
}

func TestFinishEngagementClosesOutCreatedArtifacts(t *testing.T) {
	t.Parallel()
	pool := covAPool(t)
	run := func(_ context.Context, _, cmd string) (string, error) {
		switch {
		case strings.Contains(cmd, "still-present"):
			return "present", nil
		case strings.Contains(cmd, "fail-teardown"):
			return "boom", errors.New("exit 1")
		default:
			return "", nil
		}
	}
	store := pgdb.NewCreatedArtifacts(pool)
	svc := artifactledger.NewService(store, run, zap.NewNop())
	srv := mcp.NewServer(zap.NewNop())
	closeout := func(ctx context.Context, id int64) (artifactledger.Report, error) { return svc.CloseOut(ctx, id) }
	registerEngagementTools(srv, nil, pool, nil, nil, nil, false, false, execgate.OperatorApproval{}, nil, zap.NewNop(), closeout)
	engs := covAEngagements(pool)
	eng, err := engs.Start(context.Background(), pgdb.Engagement{Name: "closeout", Target: "app.example.com", Scope: []byte(`{"hostnames":["app.example.com"]}`)})
	if err != nil {
		t.Fatal(err)
	}
	bound, err := sandbox.BindEngagement(context.Background(), eng.ID, "", eng.Target, eng.Scope, sandbox.EngagementState{})
	if err != nil {
		t.Fatal(err)
	}
	// One artifact verified removed; one still present (outstanding); one teardown fails.
	for _, in := range []artifactledger.CreateInput{
		{EngagementID: eng.ID, Kind: artifactledger.KindAccount, Label: "ok account", Box: "lab-box", Teardown: "remove ok", Verify: "check ok"},
		{EngagementID: eng.ID, Kind: artifactledger.KindUploadedFile, Label: "stuck upload", Box: "lab-box", Teardown: "remove stuck", Verify: "still-present"},
		{EngagementID: eng.ID, Kind: artifactledger.KindVM, Label: "failed vm", Box: "lab-box", Teardown: "fail-teardown", Verify: "check vm"},
	} {
		if _, err := svc.Record(bound, in); err != nil {
			t.Fatal(err)
		}
	}
	text, isErr := covACall(t, srv, bound, mcp.ToolFinishEngagement, map[string]any{"id": float64(eng.ID)})
	if isErr {
		t.Fatalf("finish_engagement = %q", text)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatal(err)
	}
	if out["status"] != "complete" || out["artifacts_torn_down"] != float64(1) || out["artifacts_outstanding"] != float64(2) {
		t.Errorf("finish result = %v", out)
	}
	report, ok := out["artifact_report"].([]any)
	if !ok || len(report) != 3 {
		t.Fatalf("artifact_report = %v", out["artifact_report"])
	}
	statuses := map[string]string{}
	for _, raw := range report {
		entry, _ := raw.(map[string]any)
		statuses[entry["label"].(string)] = entry["status"].(string)
	}
	if statuses["ok account"] != artifactledger.StatusTornDown || statuses["stuck upload"] != artifactledger.StatusOutstanding ||
		statuses["failed vm"] != artifactledger.StatusOutstanding {
		t.Errorf("report statuses = %v", statuses)
	}
	// The ledger rows and the close-out report event are recorded.
	arts, err := store.ListByEngagement(context.Background(), eng.ID)
	if err != nil || len(arts) != 3 {
		t.Fatalf("ledger rows = %+v, %v", arts, err)
	}
	var reportEvents int
	if err := pool.QueryRow(context.Background(), `SELECT count(*) FROM harness.activity_events
		WHERE engagement_id = $1 AND event_type = $2`, eng.ID, "artifact_closeout_report").Scan(&reportEvents); err != nil || reportEvents != 1 {
		t.Errorf("close-out report events = %d, %v", reportEvents, err)
	}
	// Finishing without a closeout callback still reports zero artifacts keys? No: callback omitted -> keys absent.
	srv2 := mcp.NewServer(zap.NewNop())
	registerEngagementTools(srv2, nil, pool, nil, nil, nil, false, false, execgate.OperatorApproval{}, nil, zap.NewNop())
	eng2, err := engs.Start(context.Background(), pgdb.Engagement{Name: "no-closeout", Target: "app.example.com", Scope: []byte(`{"hostnames":["app.example.com"]}`)})
	if err != nil {
		t.Fatal(err)
	}
	bound2, _ := sandbox.BindEngagement(context.Background(), eng2.ID, "", eng2.Target, eng2.Scope, sandbox.EngagementState{})
	if text, isErr := covACall(t, srv2, bound2, mcp.ToolFinishEngagement, map[string]any{"id": float64(eng2.ID)}); isErr || strings.Contains(text, "artifacts_torn_down") {
		t.Errorf("finish without closeout = %v %q", isErr, text)
	}
}
