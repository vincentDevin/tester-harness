package builtin

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/detevents"
	"tester-harness/internal/mcp"
	"tester-harness/internal/testkit/pgtest"

	"go.uber.org/zap"
)

// genExchanges / genBlobs are an in-memory evidence source so the tool test
// controls which exchanges fall inside the technique's windows without touching
// the capture tables.
type genExchanges struct{ rows []pgdb.HTTPExchange }

func (f genExchanges) List(context.Context, pgdb.ListHTTPExchangesInput) ([]pgdb.HTTPExchange, error) {
	return f.rows, nil
}

type genBlobs struct{ docs map[string][]byte }

func (f genBlobs) Get(sha string) ([]byte, error) {
	if b, ok := f.docs[sha]; ok {
		return b, nil
	}
	return nil, errors.New("not found")
}

func uaDoc(ua string) []byte {
	return []byte(`{"url":"https://app.example.com/product","request":{"headers":{"User-Agent":["` + ua + `"]}}}`)
}

func TestGenerateDetectionTool(t *testing.T) {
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
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "gen", Target: "app.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatalf("start engagement: %v", err)
	}
	obs := pgdb.NewTechniqueObservations(pool)
	rules := pgdb.NewGeneratedRules(pool)

	t0 := time.Now().Add(-time.Hour).UTC()
	// Two runs of T1190, each a ten-minute window with its own per-run marker.
	mk := func(refID int64, start time.Time, marker string) pgdb.TechniqueObservation {
		end := start.Add(10 * time.Minute)
		o, oerr := obs.Upsert(ctx, pgdb.ObserveInput{
			EngagementID: eng.ID, Kind: pgdb.ObservationKindToolRun, RefID: refID,
			ATTCKTechniqueID: "T1190", Marker: marker, StartedAt: start, FinishedAt: &end,
		})
		if oerr != nil {
			t.Fatalf("observe: %v", oerr)
		}
		return o
	}
	run1 := mk(101, t0, "run-aaaa")
	mk(102, t0.Add(time.Hour), "run-bbbb")

	// Exchanges: two sqlmap requests to /product inside the runs (versions
	// differ, as a per-run token would), and ordinary browsing outside — one of
	// it also to /product, so the path is baseline traffic and only the tool
	// User-Agent distinguishes the attack.
	rows := []pgdb.HTTPExchange{
		{Host: "app.example.com", Path: "/product", StartedAt: t0.Add(time.Minute), EvidenceSHA256: "a"},
		{Host: "app.example.com", Path: "/product", StartedAt: t0.Add(time.Hour + time.Minute), EvidenceSHA256: "b"},
		{Host: "app.example.com", Path: "/home", StartedAt: t0.Add(30 * time.Minute), EvidenceSHA256: "c"},
		{Host: "app.example.com", Path: "/product", StartedAt: t0.Add(31 * time.Minute), EvidenceSHA256: "d"},
	}
	blobs := genBlobs{docs: map[string][]byte{
		"a": uaDoc("sqlmap/1.5.2"),
		"b": uaDoc("sqlmap/1.6.0"),
		"c": uaDoc("Mozilla/5.0"),
		"d": uaDoc("Mozilla/5.0"),
	}}
	collector := detevents.NewCollector(genExchanges{rows: rows}, blobs, detevents.Sources{})

	srv := mcp.NewServer(zap.NewNop())
	registerGenerateDetectionTool(srv, obs, collector, rules, nil, zap.NewNop())

	res, _, err := srv.CallTool(ctx, "generate_detection", map[string]any{"observation_id": float64(run1.ID)})
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if res.IsError {
		t.Fatalf("tool error: %s", res.Content[0].Text)
	}
	var out struct {
		OK        bool   `json:"ok"`
		Status    string `json:"status"`
		Body      string `json:"body"`
		Technique string `json:"technique"`
		RuleID    int64  `json:"generated_rule_id"`
	}
	if err := json.Unmarshal([]byte(res.Content[0].Text), &out); err != nil {
		t.Fatalf("parse result %q: %v", res.Content[0].Text, err)
	}
	if !out.OK || out.Status != pgdb.GeneratedStatusCandidate {
		t.Fatalf("want a candidate, got ok=%v status=%q body=%q", out.OK, out.Status, out.Body)
	}
	if !strings.Contains(out.Body, "sqlmap") || strings.Contains(out.Body, "1.5.2") || strings.Contains(out.Body, "run-aaaa") {
		t.Errorf("rule should key on sqlmap, not a version or marker:\n%s", out.Body)
	}

	stored, err := rules.List(ctx, pgdb.GeneratedRuleFilter{EngagementID: eng.ID})
	if err != nil || len(stored) != 1 || stored[0].ID != out.RuleID {
		t.Fatalf("expected one stored candidate: %v (n=%d)", err, len(stored))
	}
}
