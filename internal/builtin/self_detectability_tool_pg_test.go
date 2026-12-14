package builtin

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/detevents"
	"tester-harness/internal/mcp"
	"tester-harness/internal/selfdetect"
	"tester-harness/internal/testkit/pgtest"
)

func TestSelfDetectabilityTool(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	packs := pgdb.NewDetectionPacks(pool)
	if _, err := packs.Import(ctx, pgdb.ImportPackInput{Name: "p", Rules: []pgdb.ImportRuleInput{{
		RuleUID: "r-ua", Format: "sigma", Title: "scanner UA", Techniques: []string{"T1595"}, Evaluable: true,
		Body: "logsource: {category: webserver}\ndetection: {sel: {user_agent|contains: sqlmap}, condition: sel}",
	}}}); err != nil {
		t.Fatalf("import: %v", err)
	}

	row := pgdb.HTTPExchange{Method: "GET", Host: "app.example.com", Path: "/", Status: intPtr(200), EvidenceSHA256: "sha-1"}
	doc := `{"url":"https://app.example.com/","request":{"headers":{"User-Agent":["sqlmap/1.5"]}}}`
	collector := detevents.NewCollector(
		fakeExchangeLister{rows: []pgdb.HTTPExchange{row}},
		fakeBlobStore{blobs: map[string][]byte{"sha-1": []byte(doc)}},
		detevents.Sources{},
	)

	srv := mcp.NewServer(zap.NewNop())
	registerSelfDetectabilityTool(srv, collector, packs, nil)

	res, _, err := srv.CallTool(ctx, "self_detectability", map[string]any{"engagement_id": float64(1)})
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("tool error: %s", res.Content[0].Text)
	}
	var rep selfdetect.Report
	if err := json.Unmarshal([]byte(res.Content[0].Text), &rep); err != nil {
		t.Fatalf("report json: %v (%q)", err, res.Content[0].Text)
	}
	if len(rep.RuleHits) != 1 || rep.RuleHits[0].RuleUID != "r-ua" {
		t.Errorf("rule hits = %+v, want the scanner-UA rule", rep.RuleHits)
	}
	foundUA := false
	for _, h := range rep.FootprintHits {
		if h.SignalID == "web-tool-user-agent" {
			foundUA = true
		}
	}
	if !foundUA {
		t.Errorf("footprint hits = %+v, want the tool user-agent signal", rep.FootprintHits)
	}

	// Missing engagement id and no store are refused, not panics.
	if r, _, _ := srv.CallTool(ctx, "self_detectability", map[string]any{}); !r.IsError || !strings.Contains(r.Content[0].Text, "engagement_id") {
		t.Errorf("missing id = %q", r.Content[0].Text)
	}
	bare := mcp.NewServer(zap.NewNop())
	registerSelfDetectabilityTool(bare, nil, nil, nil)
	if r, _, _ := bare.CallTool(ctx, "self_detectability", map[string]any{"engagement_id": float64(1)}); !r.IsError {
		t.Errorf("no store should error: %q", r.Content[0].Text)
	}
	registerSelfDetectabilityTool(nil, collector, packs, nil) // nil server is a no-op
}
