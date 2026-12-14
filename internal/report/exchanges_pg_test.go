package report

import (
	"context"
	"strings"
	"testing"
	"time"

	pgdb "tester-harness/internal/database/postgres"
)

// A finding's report entry lists the captured HTTP it cites, and only that.
func TestReportListsCitedExchanges(t *testing.T) {
	pool := newReportTestPool(t)
	ctx := context.Background()
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "report-capture", Target: "app.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	fid, _, err := engs.RecordFinding(ctx, pgdb.RecordFindingInput{
		EngagementID: eng.ID, TargetID: eng.TargetID, Title: "Admin panel reachable", Severity: "MEDIUM", Fingerprint: "fp-capture",
	})
	if err != nil {
		t.Fatal(err)
	}
	exchanges := pgdb.NewHTTPExchanges(pool)
	status := 200
	for i, capture := range []string{"cited", "uncited"} {
		in := pgdb.RecordHTTPExchangeInput{Document: pgdb.EvidenceBlob{SHA256: strings.Repeat(string("de"[i]), 64), Bytes: 90,
			MediaType: "application/vnd.harness.http-exchange+json"}}
		in.EngagementID, in.CaptureID, in.Method, in.Host, in.Path, in.Status = eng.ID, capture, "GET", "app.example.com", "/admin", &status
		in.StartedAt, in.EvidenceSHA256 = time.Date(2026, 3, 1, 10, i, 0, 0, time.UTC), in.Document.SHA256
		if _, err := exchanges.Record(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	all, err := exchanges.List(ctx, pgdb.ListHTTPExchangesInput{EngagementID: eng.ID})
	if err != nil || len(all) != 2 {
		t.Fatal(all, err)
	}
	if _, err := exchanges.Cite(ctx, eng.ID, fid, []int64{all[0].ID}); err != nil {
		t.Fatal(err)
	}

	b := NewBuilder(engs, pgdb.NewToolRuns(pool), pgdb.NewAuthorizations(pool))
	b.SetHTTPExchanges(exchanges)
	rep, err := b.Build(ctx, eng.ID, BuildOptions{GeneratedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) != 1 || len(rep.Findings[0].Exchanges) != 1 {
		t.Fatalf("findings = %+v", rep.Findings)
	}
	x := rep.Findings[0].Exchanges[0]
	if x.ID != all[0].ID || x.Path != "/admin" || *x.Status != 200 || x.SHA256 != strings.Repeat("d", 64) {
		t.Errorf("cited exchange = %+v", x)
	}
	if out := render(t, rep, FormatMarkdown); !strings.Contains(out, "`GET app.example.com/admin` → 200") ||
		strings.Contains(out, "No supporting evidence is attached") {
		t.Errorf("rendered finding:\n%s", out)
	}

	// A store that cannot be read fails the report rather than leaving the
	// evidence out silently.
	pool.Close()
	if _, err := b.buildExchanges(ctx, fid); err == nil {
		t.Error("a failing store was ignored")
	}
}
