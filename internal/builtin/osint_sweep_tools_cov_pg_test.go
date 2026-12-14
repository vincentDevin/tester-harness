package builtin

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/mcp"
	"tester-harness/internal/osint"
	"tester-harness/internal/toolapi"
)

func TestOSINTSweepToolsWithoutStores(t *testing.T) {
	t.Parallel()
	srv := mcp.NewServer(zap.NewNop())
	registerOSINTSweepTools(osintSweepDeps{server: srv}) // nil logger falls back to a no-op
	ctx := context.Background()
	for _, tc := range []struct{ tool, want string }{
		{mcp.ToolOSINTSweep, "requires the OSINT sweeper"},
		{mcp.ToolResearchAppend, "research_append requires Postgres"},
		{mcp.ToolResearchGet, "research_get requires Postgres"},
	} {
		if text, isErr := covACall(t, srv, ctx, tc.tool, map[string]any{"engagement_id": 1, "body": "x"}); !isErr || !strings.Contains(text, tc.want) {
			t.Errorf("%s = %v %q, want %q", tc.tool, isErr, text, tc.want)
		}
	}
}

func TestOSINTSweepToolRunsAndValidates(t *testing.T) {
	t.Parallel()
	pool := covAPool(t)
	engs := covAEngagements(pool)
	assets, notes := pgdb.NewOSINTAssets(pool), pgdb.NewResearchNotes(pool)
	srv := mcp.NewServer(zap.NewNop())
	sweeper := osint.NewSweeper(srv, assets, pgdb.NewDiscoveredHosts(pool), notes, engs, nil, nil)
	registerOSINTSweepTools(osintSweepDeps{server: srv, sweeper: sweeper, assets: assets, notes: notes, engagements: engs, logger: zap.NewNop()})

	text := func(s string) func(context.Context, map[string]any) (*toolapi.ToolResult, error) {
		return func(context.Context, map[string]any) (*toolapi.ToolResult, error) {
			return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: s}}}, nil
		}
	}
	srv.RegisterTool(toolapi.Tool{Name: "subfinder"}, text("www.example.com\napi.example.com\nunrelated.example.org\n"))
	srv.RegisterTool(toolapi.Tool{Name: "crt_sh"}, text(""))
	srv.RegisterTool(toolapi.Tool{Name: "waybackurls"}, text("https://www.example.com/login\nhttps://www.example.com/admin\n"))
	srv.RegisterTool(toolapi.Tool{Name: "gau"}, func(context.Context, map[string]any) (*toolapi.ToolResult, error) {
		return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: "gau failed"}}, IsError: true}, nil
	})

	ctx := context.Background()
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "sweep", Target: "example.com", Scope: []byte(`{"hostnames":["example.com",".example.com"]}`)})
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		args map[string]any
		want string
	}{
		{map[string]any{}, "Missing or invalid `engagement_id`"},
		{map[string]any{"engagement_id": 0}, "Missing or invalid `engagement_id`"},
		{map[string]any{"engagement_id": eng.ID, "mode": "loud"}, `Invalid ` + "`mode`"},
		{map[string]any{"engagement_id": eng.ID, "resolve_limit": 0}, "`resolve_limit` must be a positive integer"},
		{map[string]any{"engagement_id": eng.ID, "resolve_limit": "many"}, "`resolve_limit` must be a positive integer"},
		{map[string]any{"engagement_id": 987654}, "OSINT sweep failed"},
	} {
		if text, isErr := covACall(t, srv, ctx, mcp.ToolOSINTSweep, tc.args); !isErr || !strings.Contains(text, tc.want) {
			t.Errorf("sweep %v = %v %q, want %q", tc.args, isErr, text, tc.want)
		}
	}

	out := covAOK(t, srv, ctx, mcp.ToolOSINTSweep, map[string]any{"engagement_id": eng.ID, "mode": " passive-only ", "resolve_limit": 5})
	if out["mode"] != osint.ModePassiveOnly || out["steps_run"] != float64(4) || out["step_errors"] != float64(1) || out["subdomains_found"].(float64) < 2 || out["urls_found"] != float64(2) {
		t.Errorf("sweep result = %v", out)
	}

	// The sweep's assets and summary notes render in the research document.
	doc, isErr := covACall(t, srv, ctx, mcp.ToolResearchGet, map[string]any{"engagement_id": eng.ID})
	if isErr || !strings.Contains(doc, "Research document — sweep") || !strings.Contains(doc, "www.example.com") {
		t.Errorf("research_get markdown = %v %q", isErr, doc)
	}
}

func TestResearchNotesRoundTrip(t *testing.T) {
	t.Parallel()
	pool := covAPool(t)
	engs := covAEngagements(pool)
	assets, notes := pgdb.NewOSINTAssets(pool), pgdb.NewResearchNotes(pool)
	srv := mcp.NewServer(zap.NewNop())
	registerOSINTSweepTools(osintSweepDeps{server: srv, assets: assets, notes: notes, engagements: engs})
	ctx := context.Background()
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "notes", Target: "notes.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		args map[string]any
		want string
	}{
		{map[string]any{"body": "x"}, "Missing or invalid `engagement_id`"},
		{map[string]any{"engagement_id": eng.ID, "body": "   "}, "Missing `body`"},
		{map[string]any{"engagement_id": 987654, "body": "orphan"}, "Failed to append research note"},
	} {
		if text, isErr := covACall(t, srv, ctx, mcp.ToolResearchAppend, tc.args); !isErr || !strings.Contains(text, tc.want) {
			t.Errorf("append %v = %v %q, want %q", tc.args, isErr, text, tc.want)
		}
	}
	for _, args := range []map[string]any{
		{"engagement_id": eng.ID, "body": "Registrar is Example Registrar.", "topic": "infra", "heading": "Registrar"},
		{"engagement_id": eng.ID, "body": "Staff page lists three admins.", "topic": "people"},
		{"engagement_id": eng.ID, "body": "Unfiled note."},
	} {
		if out := covAOK(t, srv, ctx, mcp.ToolResearchAppend, args); out["appended"] != true || out["id"] == nil {
			t.Errorf("append %v = %v", args, out)
		}
	}
	for i := 0; i < osintResearchAssetSample+5; i++ {
		if _, err := assets.Upsert(ctx, eng.ID, "subdomain", fmt.Sprintf("h%d.notes.example.com", i), "test"); err != nil {
			t.Fatal(err)
		}
	}

	if text, isErr := covACall(t, srv, ctx, mcp.ToolResearchGet, map[string]any{}); !isErr || !strings.Contains(text, "Missing or invalid `engagement_id`") {
		t.Errorf("get without an engagement = %v %q", isErr, text)
	}

	md, isErr := covACall(t, srv, ctx, mcp.ToolResearchGet, map[string]any{"engagement_id": eng.ID})
	for _, want := range []string{"Research document — notes", "Registrar is Example Registrar.", "Staff page lists three admins.", "Unfiled note."} {
		if isErr || !strings.Contains(md, want) {
			t.Errorf("markdown missing %q in %q", want, md)
		}
	}

	filtered, _ := covACall(t, srv, ctx, mcp.ToolResearchGet, map[string]any{"engagement_id": eng.ID, "topic": " infra ", "format": " MARKDOWN "})
	if !strings.Contains(filtered, "Registrar is Example Registrar.") || strings.Contains(filtered, "Staff page lists") {
		t.Errorf("topic filter = %q", filtered)
	}

	js := covAOK(t, srv, ctx, mcp.ToolResearchGet, map[string]any{"engagement_id": eng.ID, "format": "json"})
	if js["name"] != "notes" || js["target"] != "notes.example.com" || len(js["notes"].([]any)) != 3 ||
		len(js["assets"].([]any)) != osintResearchAssetSample || js["asset_counts"].(map[string]any)["subdomain"] != float64(osintResearchAssetSample+5) {
		t.Errorf("json document: name %v target %v notes %d assets %d counts %v",
			js["name"], js["target"], len(js["notes"].([]any)), len(js["assets"].([]any)), js["asset_counts"])
	}

	// Without the engagements store the document is still served, just unnamed.
	bare := mcp.NewServer(zap.NewNop())
	registerOSINTSweepTools(osintSweepDeps{server: bare, assets: assets, notes: notes})
	js = covAOK(t, bare, ctx, mcp.ToolResearchGet, map[string]any{"engagement_id": eng.ID, "format": "json"})
	if js["name"] != "" || js["target"] != "" {
		t.Errorf("unnamed json document = %v", js)
	}
}

func TestResearchToolsStoreFailure(t *testing.T) {
	t.Parallel()
	pool, err := pgdb.New(context.Background(), covADSN(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	pool.Close()
	srv := mcp.NewServer(zap.NewNop())
	registerOSINTSweepTools(osintSweepDeps{server: srv, assets: pgdb.NewOSINTAssets(pool), notes: pgdb.NewResearchNotes(pool)})
	ctx := context.Background()
	if text, isErr := covACall(t, srv, ctx, mcp.ToolResearchAppend, map[string]any{"engagement_id": 1, "body": "x"}); !isErr || !strings.Contains(text, "Failed to append research note") {
		t.Errorf("append on a failing store = %v %q", isErr, text)
	}
	if text, isErr := covACall(t, srv, ctx, mcp.ToolResearchGet, map[string]any{"engagement_id": 1}); !isErr || !strings.Contains(text, "Failed to load research notes") {
		t.Errorf("get on a failing store = %v %q", isErr, text)
	}
}
