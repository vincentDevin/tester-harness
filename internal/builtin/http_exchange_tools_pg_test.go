package builtin

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/mcp"
)

func seedCaptured(t *testing.T, store *pgdb.HTTPExchanges, engagementID int64, capture, path string, status int) {
	t.Helper()
	in := pgdb.RecordHTTPExchangeInput{Document: pgdb.EvidenceBlob{SHA256: fmt.Sprintf("%064x", len(capture)*31+int(engagementID)),
		Bytes: 100, MediaType: "application/vnd.harness.http-exchange+json"}}
	in.EngagementID, in.CaptureID, in.Method, in.Host, in.Path, in.Status = engagementID, capture, "GET", "shop.example.com", path, &status
	in.StartedAt, in.EvidenceSHA256 = time.Now(), in.Document.SHA256
	if _, err := store.Record(context.Background(), in); err != nil {
		t.Fatal(err)
	}
}

// The agent lists what was captured for its engagement and cites it from a
// finding; another engagement's exchanges are neither listed nor citable.
func TestListAndCiteHTTPExchanges(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool := covAPool(t)
	engs := covAEngagements(pool)
	store := pgdb.NewHTTPExchanges(pool)
	srv := mcp.NewServer(zap.NewNop())
	registerVulnerabilityTool(vulnerabilityDeps{server: srv, engagements: engs, exchanges: store, logger: zap.NewNop()})
	registerHTTPExchangeTools(srv, store, zap.NewNop())

	if text, isErr := covACall(t, srv, ctx, mcp.ToolListHTTPExchanges, nil); !isErr || !strings.Contains(text, "No active engagement") {
		t.Errorf("unbound = %v %q", isErr, text)
	}
	bound, eng := covABound(t, pool, "cite", "shop.example.com", `{}`)
	_, other := covABound(t, pool, "cite-other", "shop.example.com", `{}`)
	if text, isErr := covACall(t, srv, bound, mcp.ToolListHTTPExchanges, nil); isErr || !strings.Contains(text, "No captured HTTP exchanges match") {
		t.Errorf("nothing captured = %v %q", isErr, text)
	}
	seedCaptured(t, store, eng.ID, "a", "/login", 200)
	seedCaptured(t, store, eng.ID, "bb", "/admin", 403)
	seedCaptured(t, store, other.ID, "ccc", "/", 200)

	text, isErr := covACall(t, srv, bound, mcp.ToolListHTTPExchanges, map[string]any{"status": 200.0})
	if isErr || !strings.Contains(text, "1 captured HTTP exchange(s)") || !strings.Contains(text, "GET shop.example.com/login  200") {
		t.Fatalf("listed = %v %q", isErr, text)
	}
	list, err := store.List(ctx, pgdb.ListHTTPExchangesInput{EngagementID: eng.ID})
	if err != nil || len(list) != 2 {
		t.Fatal(list, err)
	}
	foreign, err := store.List(ctx, pgdb.ListHTTPExchangesInput{EngagementID: other.ID})
	if err != nil || len(foreign) != 1 {
		t.Fatal(foreign, err)
	}

	finding := func(ids ...int64) map[string]any {
		raw := make([]any, len(ids))
		for i, id := range ids {
			raw[i] = float64(id)
		}
		return map[string]any{"title": "Admin panel reachable", "severity": "medium", "exchange_ids": raw}
	}
	if text, isErr := covACall(t, srv, bound, mcp.ToolRecordVulnerability, finding(list[0].ID, foreign[0].ID)); !isErr || !strings.Contains(text, "not all this engagement's") {
		t.Errorf("a foreign exchange = %v %q", isErr, text)
	}
	if text, isErr := covACall(t, srv, bound, mcp.ToolRecordVulnerability, map[string]any{"title": "x", "severity": "low", "exchange_ids": "1"}); !isErr {
		t.Errorf("a malformed exchange_ids = %q", text)
	}
	if fs, err := engs.ListFindings(ctx, eng.ID); err != nil || len(fs) != 0 {
		t.Errorf("a refused citation still recorded a finding: %v, %v", fs, err)
	}
	text, isErr = covACall(t, srv, bound, mcp.ToolRecordVulnerability, finding(list[0].ID, list[1].ID))
	if isErr || !strings.Contains(text, "Its evidence includes 2 captured HTTP exchange(s)") {
		t.Fatalf("cited = %v %q", isErr, text)
	}
	var cited int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM harness.evidence_refs WHERE ref_table = 'vulnerabilities' AND basis = 'cited' AND engagement_id = $1`, eng.ID).
		Scan(&cited); err != nil || cited != 2 {
		t.Errorf("cited references = %d, %v", cited, err)
	}

	// Without a store, nothing can be listed or cited.
	bare := mcp.NewServer(zap.NewNop())
	registerVulnerabilityTool(vulnerabilityDeps{server: bare, engagements: engs, logger: zap.NewNop()})
	registerHTTPExchangeTools(bare, nil, zap.NewNop())
	if text, isErr := covACall(t, bare, bound, mcp.ToolListHTTPExchanges, nil); !isErr || !strings.Contains(text, "needs the database") {
		t.Errorf("list without a store = %v %q", isErr, text)
	}
	if text, isErr := covACall(t, bare, bound, mcp.ToolRecordVulnerability, finding(list[0].ID)); !isErr || !strings.Contains(text, "need the database") {
		t.Errorf("cite without a store = %v %q", isErr, text)
	}
}
