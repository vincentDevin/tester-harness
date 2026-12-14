package postgres

import (
	"context"
	"strings"
	"testing"
	"time"

	"tester-harness/internal/cve"
)

func TestCVEsKeepEachSource(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool := newTestPool(t)
	store := NewCVEs(pool)
	at := func(day int) *time.Time { t := time.Date(2026, 4, day, 0, 0, 0, 0, time.UTC); return &t }
	score := 7.5
	osv := cve.Record{ID: "CVE-2026-40001", SourceID: "GHSA-1", Summary: "from osv", Modified: at(3),
		Affected:   []cve.Affected{{Product: "nginx", Ecosystem: "Debian:12", Constraint: "< 1.22.1-9"}},
		Severities: []cve.Severity{{Kind: "cvss_v3", Score: &score, Vector: "CVSS:3.1/AV:N"}}}
	cve5 := cve.Record{ID: "CVE-2026-40001", SourceID: "CVE-2026-40001", Summary: "from the CNA", Published: at(1), Modified: at(5),
		Affected: []cve.Affected{{Vendor: "Example", Product: "nginx", Constraint: ">= 1.27.0, < 1.27.5"}, {Product: "agent", Constraint: "*"}}}
	digest := func(c byte) string { return strings.Repeat(string(c), 64) }

	if err := store.Put(ctx, osv, CVEImport{Source: cve.FormatOSV, SHA256: digest('a'), ImportedBy: "op"}); err != nil {
		t.Fatal(err)
	}
	if err := store.Put(ctx, cve5, CVEImport{Source: cve.FormatCVE5, SHA256: digest('b'), ImportedBy: "op"}); err != nil {
		t.Fatal(err)
	}
	affected := func() map[string]int {
		t.Helper()
		out := map[string]int{}
		rows, err := pool.Query(ctx, `SELECT source FROM harness.cve_affected WHERE cve_id = $1`, osv.ID)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var s string
			_ = rows.Scan(&s)
			out[s]++
		}
		return out
	}
	if got := affected(); got["osv"] != 1 || got["cve5"] != 2 {
		t.Errorf("affected by source = %v, want each source's own", got)
	}
	var summary, from string
	if err := pool.QueryRow(ctx, `SELECT summary, summary_source FROM harness.cve_records WHERE id = $1`, osv.ID).Scan(&summary, &from); err != nil ||
		summary != "from the CNA" || from != "cve5" {
		t.Errorf("summary = %q from %q, %v; want the most recently modified source's", summary, from, err)
	}

	// An older OSV record replaces only OSV's ranges, and not the newer summary.
	osv.Affected, osv.Severities = []cve.Affected{{Product: "nginx", Constraint: "< 1.22.2"}, {Product: "nginx-full", Constraint: "< 1.22.2"}}, nil
	if err := store.Put(ctx, osv, CVEImport{Source: cve.FormatOSV, SHA256: digest('c'), ImportedBy: "op2"}); err != nil {
		t.Fatal(err)
	}
	if got := affected(); got["osv"] != 2 || got["cve5"] != 2 {
		t.Errorf("after re-import = %v", got)
	}
	var sha, by string
	var severities int
	if err := pool.QueryRow(ctx, `SELECT sha256, imported_by, (SELECT count(*) FROM harness.cve_severities WHERE cve_id = $1 AND source = 'osv')
		FROM harness.cve_sources WHERE cve_id = $1 AND source = 'osv'`, osv.ID).Scan(&sha, &by, &severities); err != nil ||
		sha != digest('c') || by != "op2" || severities != 0 {
		t.Errorf("osv's provenance = %s by %s with %d severities, %v", sha, by, severities, err)
	}
	if err := pool.QueryRow(ctx, `SELECT summary FROM harness.cve_records WHERE id = $1`, osv.ID).Scan(&summary); err != nil || summary != "from the CNA" {
		t.Errorf("an older record replaced the summary with %q", summary)
	}

	if err := store.Put(ctx, cve.Record{ID: "not-a-cve"}, CVEImport{Source: cve.FormatOSV, SHA256: digest('d')}); err == nil {
		t.Error("a record without a CVE id was stored")
	}
	if err := store.Put(ctx, cve.Record{ID: "CVE-2026-40002"}, CVEImport{Source: "nvd", SHA256: digest('d')}); err == nil {
		t.Error("an unknown source was stored")
	}
	var none *CVEs
	if err := none.Put(ctx, osv, CVEImport{}); err == nil {
		t.Error("a nil store stored")
	}
	if NewCVEs(nil) != nil {
		t.Error("a store without a pool")
	}
}
