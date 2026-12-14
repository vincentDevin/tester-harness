package report

import (
	"context"
	"strings"
	"testing"

	"tester-harness/internal/cve"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/testkit/pgtest"

	"go.uber.org/zap"
)

// A finding promoted from a CVE match names the product and version the
// match found; any other finding names none, and the advisory says so.
func TestReportNamesAffectedProducts(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	t.Cleanup(pool.Close)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	hosts, matches := pgdb.NewDiscoveredHosts(pool), pgdb.NewCVEMatches(pool)
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "affected", Target: "affected.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	h, err := hosts.UpsertHost(ctx, eng.ID, "198.51.100.20", "", "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hosts.UpsertService(ctx, h, 80, "tcp", "", "nginx 1.27.3", ""); err != nil {
		t.Fatal(err)
	}
	if err := pgdb.NewCVEs(pool).Put(ctx, cve.Record{ID: "CVE-2026-70001", Summary: "Request smuggling",
		Affected: []cve.Affected{{Vendor: "F5", Product: "NGINX", Constraint: "< 1.28"}}},
		pgdb.CVEImport{Source: cve.FormatCVE5, SHA256: strings.Repeat("e", 64), ImportedBy: "op"}); err != nil {
		t.Fatal(err)
	}
	if _, err := matches.Correlate(ctx, eng.ID); err != nil {
		t.Fatal(err)
	}
	list, err := matches.List(ctx, eng.ID, pgdb.ListCVEMatches{})
	if err != nil || len(list) != 1 {
		t.Fatalf("matches = %+v, %v", list, err)
	}
	promoted, err := matches.Promote(ctx, eng.ID, list[0].ID, "alice")
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := engs.RecordFinding(ctx, pgdb.RecordFindingInput{EngagementID: eng.ID, TargetID: eng.TargetID,
		Title: "Directory listing", Severity: "LOW", Fingerprint: "fp-listing"})
	if err != nil {
		t.Fatal(err)
	}

	b := NewBuilder(engs, pgdb.NewToolRuns(pool), pgdb.NewAuthorizations(pool))
	b.SetCVEMatches(matches)
	rep, err := b.Build(ctx, eng.ID, BuildOptions{})
	if err != nil {
		t.Fatal(err)
	}
	byID := map[int64][]AffectedProduct{}
	for _, f := range rep.Findings {
		byID[f.ID] = f.Affected
	}
	if got := byID[*promoted.FindingID]; len(got) != 1 || got[0] != (AffectedProduct{CVE: "CVE-2026-70001", Product: "nginx", Version: "1.27.3"}) {
		t.Errorf("promoted finding: affected = %+v", got)
	}
	if got := byID[other]; got != nil {
		t.Errorf("a finding no match was promoted to: affected = %+v", got)
	}
	var md strings.Builder
	if err := NewCoreReporter().Render(ctx, &md, rep, FormatMarkdown, ProfileDisclosure); err != nil ||
		!strings.Contains(md.String(), "| Affected | nginx 1.27.3 (CVE-2026-70001) |") || !strings.Contains(md.String(), "| Affected | not established |") {
		t.Errorf("advisory = %v:\n%s", err, md.String())
	}

	pool.Close()
	if err := b.attachAffected(ctx, eng.ID, rep.Findings); err == nil {
		t.Error("CVE matches that cannot be read were ignored")
	}
}
