package report

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	pgdb "tester-harness/internal/database/postgres"
)

// A finding lists the screenshots it cites, by address; one the engagement
// keeps, or another kind of evidence, is not among them.
func TestReportListsScreenshots(t *testing.T) {
	pool := newReportTestPool(t)
	ctx := context.Background()
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "report-shots", Target: "app.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	fid, _, err := engs.RecordFinding(ctx, pgdb.RecordFindingInput{
		EngagementID: eng.ID, TargetID: eng.TargetID, Title: "Login over HTTP", Severity: "LOW", Fingerprint: "fp-shot",
	})
	if err != nil {
		t.Fatal(err)
	}
	index := pgdb.NewEvidenceIndex(pool)
	finding, engagement := strconv.FormatInt(fid, 10), strconv.FormatInt(eng.ID, 10)
	for _, r := range []struct {
		sha, kind, table, id, basis string
	}{
		{strings.Repeat("a", 64), pgdb.EvidenceKindScreenshot, pgdb.EvidenceRefVulnerabilities, finding, pgdb.EvidenceBasisCited},
		{strings.Repeat("b", 64), pgdb.EvidenceKindScreenshot, pgdb.EvidenceRefEngagements, engagement, pgdb.EvidenceBasisProduced},
		{strings.Repeat("c", 64), pgdb.EvidenceKindToolOutput, pgdb.EvidenceRefVulnerabilities, finding, pgdb.EvidenceBasisCited},
	} {
		if err := index.Record(ctx, pgdb.EvidenceBlob{SHA256: r.sha, Bytes: 48213, MediaType: "image/png"},
			pgdb.EvidenceRef{EngagementID: eng.ID, Kind: r.kind, RefTable: r.table, RefID: r.id, Basis: r.basis}); err != nil {
			t.Fatal(err)
		}
	}

	b := NewBuilder(engs, pgdb.NewToolRuns(pool), pgdb.NewAuthorizations(pool))
	b.SetEvidenceIndex(index)
	rep, err := b.Build(ctx, eng.ID, BuildOptions{GeneratedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) != 1 || len(rep.Findings[0].Screenshots) != 1 {
		t.Fatalf("findings = %+v", rep.Findings)
	}
	if s := rep.Findings[0].Screenshots[0]; s.SHA256 != strings.Repeat("a", 64) || s.Bytes != 48213 || s.CapturedAt.IsZero() {
		t.Errorf("screenshot = %+v", s)
	}
	out := render(t, rep, FormatMarkdown)
	if !strings.Contains(out, "Screenshots (images, which cannot be secret-masked") || !strings.Contains(out, strings.Repeat("a", 64)) ||
		strings.Contains(out, strings.Repeat("b", 64)) {
		t.Errorf("the report's screenshots:\n%s", out)
	}

	pool.Close()
	if _, err := b.Build(ctx, eng.ID, BuildOptions{GeneratedAt: time.Now()}); err == nil {
		t.Error("a report was built with the database gone")
	}
	var none *pgdb.EvidenceIndex
	if _, err := none.ForFinding(ctx, fid, pgdb.EvidenceKindScreenshot); err == nil {
		t.Error("a nil index listed a finding's evidence")
	}
}
