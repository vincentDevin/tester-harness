package builtin

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/evidence"
	"tester-harness/internal/mcp"
	"tester-harness/internal/proof"
	"tester-harness/internal/redact"
	"tester-harness/internal/retest"
	"tester-harness/internal/toolapi"
)

// A finding an exploit proved keeps the recipe that re-runs the proof, with
// its secrets named, never stored.
func TestKeepExploitRecipe(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool := covAPool(t)
	_, eng := covABound(t, pool, "exploit-recipe", "shop.example.com", `{}`)
	fid, _, err := covAEngagements(pool).RecordFinding(ctx, pgdb.RecordFindingInput{EngagementID: eng.ID, TargetID: eng.TargetID,
		Title: "RCE", Severity: "HIGH", Fingerprint: "fp-exploit-recipe"})
	if err != nil {
		t.Fatal(err)
	}
	att, err := pgdb.NewExploitAttempts(pool).Record(ctx, pgdb.RecordAttemptInput{EngagementID: eng.ID, TargetAsset: "a",
		Technique: "exploit/x", Mode: pgdb.AttemptModeDryRun, Outcome: pgdb.OutcomePlanned})
	if err != nil {
		t.Fatal(err)
	}
	recipes := pgdb.NewRetestRecipes(pool)
	d := exploitDeps{recipes: recipes, logger: zap.NewNop()}
	options := map[string]any{"RHOSTS": "198.51.100.10", "RPORT": 8080.0, "PASSWORD": "hunter2"}
	safe := redact.New(nil).MaskCredentialKeys(options)
	held := proof.Predicate{Kind: proof.KindOutputContains, Marker: "uid=0("}
	keepExploitRecipe(ctx, d, eng.ID, fid, att.ID, "exploit/multi/http/example", "shop.example.com", options, safe, held, "")

	got, found, err := recipes.Get(ctx, fid)
	if err != nil || !found || got.Source != pgdb.RecipeSourceExploit || got.AttemptID == nil || *got.AttemptID != att.ID {
		t.Fatalf("recipe = %+v, %v, %v", got, found, err)
	}
	if strings.Contains(string(got.Recipe), "hunter2") {
		t.Fatalf("a secret was stored: %s", got.Recipe)
	}
	var r retest.Recipe
	if err := json.Unmarshal(got.Recipe, &r); err != nil || len(r.NeedsSecrets) != 1 || r.NeedsSecrets[0] != "PASSWORD" || r.Predicate != held {
		t.Errorf("recipe = %+v, %v", r, err)
	}

	// A recipe that cannot be made, or kept, is logged; nothing else breaks.
	keepExploitRecipe(ctx, d, eng.ID, fid, att.ID, "exploit/x", "t", nil, nil, proof.Predicate{}, "")
	keepExploitRecipe(ctx, exploitDeps{logger: zap.NewNop()}, eng.ID, fid, att.ID, "exploit/x", "t", nil, nil, held, "")
}

// The agent's recipe is checked before anything is recorded, and kept only
// when its predicate holds against the finding's evidence.
func TestRecordVulnerabilityRetestRecipe(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool := covAPool(t)
	store, err := evidence.New(t.TempDir(), evidence.DefaultMaxBlobBytes, redact.New(nil), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	runs, recipes := pgdb.NewToolRuns(pool), pgdb.NewRetestRecipes(pool)
	srv := mcp.NewServer(zap.NewNop())
	for _, name := range []string{"curl", "nmap"} {
		srv.RegisterTool(toolapi.Tool{Name: name}, func(context.Context, map[string]any) (*toolapi.ToolResult, error) { return nil, nil })
	}
	registerVulnerabilityTool(vulnerabilityDeps{server: srv, engagements: covAEngagements(pool), toolRuns: runs, recipes: recipes,
		evidence: store, logger: zap.NewNop()})
	bound, eng := covABound(t, pool, "agent-recipe", "shop.example.com", `{"hostnames":["shop.example.com"]}`)

	// The tool run the finding links to says the admin panel answered.
	ref, err := store.PutBlob([]byte("HTTP/1.1 200 OK\n<title>Admin panel</title>"), "text/plain")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runs.Record(ctx, pgdb.RecordToolRunInput{EngagementID: eng.ID, ToolName: "curl", StdoutAddress: ref.Address(),
		Stdout: &pgdb.EvidenceBlob{SHA256: ref.SHA256, Bytes: ref.Bytes, MediaType: ref.MediaType}}); err != nil {
		t.Fatal(err)
	}
	recipe := func(marker, url string) map[string]any {
		return map[string]any{
			"steps":     []any{map[string]any{"tool": "curl", "args": map[string]any{"url": url}}},
			"predicate": map[string]any{"kind": "output_contains", "marker": marker},
			"answered": map[string]any{"steps": []any{map[string]any{"tool": "curl", "args": map[string]any{"url": "https://shop.example.com/"}}},
				"predicate": map[string]any{"kind": "output_contains", "marker": "HTTP/"}},
		}
	}
	finding := func(title string, r any) map[string]any {
		return map[string]any{"title": title, "severity": "medium", "target": "https://shop.example.com/admin", "retest": r}
	}
	for name, c := range map[string]struct {
		retest any
		want   string
	}{
		"malformed":    {map[string]any{"steps": []any{}}, "at least one step"},
		"unknown tool": {map[string]any{"steps": []any{map[string]any{"tool": "hydra"}}, "predicate": map[string]any{"kind": "output_contains", "marker": "x"}, "answered": map[string]any{"steps": []any{map[string]any{"tool": "curl"}}, "predicate": map[string]any{"kind": "output_contains", "marker": "x"}}}, `"hydra" is not a tool here`},
		"out of scope": {recipe("Admin panel", "https://evil.example.org/admin"), "outside the engagement's scope"},
	} {
		if text, isErr := covACall(t, srv, bound, mcp.ToolRecordVulnerability, finding("refused "+name, c.retest)); !isErr || !strings.Contains(text, c.want) {
			t.Errorf("%s = %v %q", name, isErr, text)
		}
	}
	if fs, err := covAEngagements(pool).ListFindings(ctx, eng.ID); err != nil || len(fs) != 0 {
		t.Fatalf("a refused recipe still recorded a finding: %v, %v", fs, err)
	}

	text, isErr := covACall(t, srv, bound, mcp.ToolRecordVulnerability, finding("Admin panel reachable", recipe("Admin panel", "https://shop.example.com/admin")))
	if isErr || !strings.Contains(text, "RETEST: the recipe is kept") {
		t.Fatalf("a recipe its evidence bears out = %v %q", isErr, text)
	}
	text, isErr = covACall(t, srv, bound, mcp.ToolRecordVulnerability, finding("Debug page reachable", recipe("Werkzeug debugger", "https://shop.example.com/console")))
	if isErr || !strings.Contains(text, "needs a manual retest") || !strings.Contains(text, "does not hold against the evidence") {
		t.Fatalf("a recipe its evidence does not bear out = %v %q", isErr, text)
	}
	fs, err := covAEngagements(pool).ListFindings(ctx, eng.ID)
	if err != nil || len(fs) != 2 {
		t.Fatalf("findings = %v, %v", fs, err)
	}
	kept := 0
	for _, f := range fs {
		if _, found, _ := recipes.Get(ctx, f.ID); found {
			kept++
		}
	}
	if kept != 1 {
		t.Errorf("recipes kept = %d, want only the one its evidence bears out", kept)
	}

	// Once an exploit proved the finding, its recipe stands: recording the
	// finding again with the agent's recipe keeps the exploit's.
	var admin int64
	for _, f := range fs {
		if f.Title == "Admin panel reachable" {
			admin = f.ID
		}
	}
	if _, err := recipes.Put(ctx, pgdb.RetestRecipe{FindingID: admin, EngagementID: eng.ID, Source: pgdb.RecipeSourceExploit,
		Recipe: json.RawMessage(`{"from":"exploit"}`)}); err != nil {
		t.Fatal(err)
	}
	if text, isErr := covACall(t, srv, bound, mcp.ToolRecordVulnerability, finding("Admin panel reachable", recipe("Admin panel", "https://shop.example.com/admin"))); isErr ||
		!strings.Contains(text, "an exploit already proved this finding") {
		t.Errorf("an agent recipe over an exploit's = %v %q", isErr, text)
	}

	// Without the stores, a recipe cannot be kept and the agent is told so.
	bare := mcp.NewServer(zap.NewNop())
	bare.RegisterTool(toolapi.Tool{Name: "curl"}, func(context.Context, map[string]any) (*toolapi.ToolResult, error) { return nil, nil })
	registerVulnerabilityTool(vulnerabilityDeps{server: bare, engagements: covAEngagements(pool), logger: zap.NewNop()})
	if text, isErr := covACall(t, bare, bound, mcp.ToolRecordVulnerability, finding("Status page reachable", recipe("Admin panel", "https://shop.example.com/status"))); isErr ||
		!strings.Contains(text, "need the database and the evidence store") {
		t.Errorf("without the stores = %v %q", isErr, text)
	}
}
