package builtin

import (
	"context"
	"errors"
	"testing"
	"time"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/detection"
	"tester-harness/internal/detevents"
	"tester-harness/internal/testkit/pgtest"
)

type fakeExchangeLister struct{ rows []pgdb.HTTPExchange }

func (f fakeExchangeLister) List(context.Context, pgdb.ListHTTPExchangesInput) ([]pgdb.HTTPExchange, error) {
	return f.rows, nil
}

type fakeBlobStore struct{ blobs map[string][]byte }

func (f fakeBlobStore) Get(sha string) ([]byte, error) {
	b, ok := f.blobs[sha]
	if !ok {
		return nil, errors.New("blob not found")
	}
	return b, nil
}

func intPtr(n int) *int { return &n }

// TestEvaluatedSource proves detection with no SIEM: an imported Sigma rule run
// over the engagement's recorded HTTP evidence fires, so Adjudicate reaches a
// technique-basis detection; a technique with no matching rule is a miss.
func TestEvaluatedSource(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	packs := pgdb.NewDetectionPacks(pool)

	const ruleBody = "logsource: {category: webserver}\ndetection: {sel: {user_agent|contains: sqlmap}, condition: sel}"
	if _, err := packs.Import(ctx, pgdb.ImportPackInput{Name: "p", Rules: []pgdb.ImportRuleInput{
		{RuleUID: "ua-1", Format: "sigma", Title: "SQLi user agent", Techniques: []string{"T1190"}, Evaluable: true, Body: ruleBody},
	}}); err != nil {
		t.Fatalf("import: %v", err)
	}

	// One recorded exchange whose captured document carries a sqlmap user agent.
	row := pgdb.HTTPExchange{Method: "POST", Host: "app.example.com", Path: "/admin", Status: intPtr(200), EvidenceSHA256: "sha-1"}
	doc := `{"url":"https://app.example.com/admin?id=1","request":{"headers":{"User-Agent":["sqlmap/1.5"]}}}`
	collector := detevents.NewCollector(
		fakeExchangeLister{rows: []pgdb.HTTPExchange{row}},
		fakeBlobStore{blobs: map[string][]byte{"sha-1": []byte(doc)}},
		detevents.Sources{},
	)
	src := evaluatedSource{collector: collector, rules: packs}

	t0 := time.Now().UTC()
	q := detection.Query{EngagementID: 1, ATTCKTechniqueID: "T1190", From: t0.Add(-time.Minute), To: t0.Add(time.Minute), AttemptExecutedAt: t0}

	ans, err := src.Query(ctx, q)
	if err != nil || ans.Status != detection.QueryAnswered {
		t.Fatalf("query = %+v (%v)", ans, err)
	}
	if len(ans.Alerts) != 1 || ans.Alerts[0].RuleID != "ua-1" || len(ans.Alerts[0].Techniques) != 1 || ans.Alerts[0].Techniques[0] != "T1190" {
		t.Fatalf("alerts = %+v", ans.Alerts)
	}
	res := detection.Adjudicate(q, ans, nil)
	if res.Verdict != detection.VerdictDetected || res.MatchBasis != detection.BasisTechnique || res.RuleID != "ua-1" {
		t.Fatalf("verdict = %+v", res)
	}

	// A technique with no evaluable rule: answered, window-covered, no alert -> missed.
	q2 := q
	q2.ATTCKTechniqueID = "T1110"
	ans2, err := src.Query(ctx, q2)
	if err != nil || len(ans2.Alerts) != 0 {
		t.Fatalf("no-rule query = %+v (%v)", ans2, err)
	}
	if res2 := detection.Adjudicate(q2, ans2, nil); res2.Verdict != detection.VerdictMissed {
		t.Errorf("no matching rule should be a miss, got %q (%s)", res2.Verdict, res2.Reason)
	}

	// Without evidence and rules the source is unreachable, never a miss.
	if a, _ := (evaluatedSource{}).Query(ctx, q); a.Status != detection.QueryUnreachable {
		t.Errorf("empty source status = %q, want unreachable", a.Status)
	}
}
