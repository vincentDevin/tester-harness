package postgres

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"tester-harness/internal/cve"
	"tester-harness/internal/priority"
)

func TestCVEMatchesCorrelate(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool := newTestPool(t)
	engs := NewEngagements(pool)
	engs.SetTargets(NewTargets(pool))
	hosts, cves, matches := NewDiscoveredHosts(pool), NewCVEs(pool), NewCVEMatches(pool)

	start := func(name string) int64 {
		t.Helper()
		e, err := engs.Start(ctx, Engagement{Name: name, Target: name + ".example.com"})
		if err != nil {
			t.Fatal(err)
		}
		return e.ID
	}
	service := func(eng int64, addr string, port int, version string) int64 {
		t.Helper()
		h, err := hosts.UpsertHost(ctx, eng, addr, "", "test")
		if err != nil {
			t.Fatal(err)
		}
		id, err := hosts.UpsertService(ctx, h, port, "tcp", "", version, "")
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	a, b := start("cve-a"), start("cve-b")
	inRange := service(a, "198.51.100.1", 80, "nginx 1.27.3")
	outOfRange := service(a, "198.51.100.2", 80, "nginx 1.27.9")
	distro := service(a, "198.51.100.3", 22, "OpenSSH 9.2p1 Debian 2+deb12u3 (protocol 2.0)")
	unknown := service(a, "198.51.100.4", 6379, "Some Appliance")
	other := service(b, "198.51.100.9", 80, "nginx 1.27.3")

	var product, version, distroName string
	if err := pool.QueryRow(ctx, `SELECT product, product_version, product_distro FROM harness.discovered_services WHERE id = $1`, distro).
		Scan(&product, &version, &distroName); err != nil || product != "openssh" || version != "9.2p1" || distroName != "debian" {
		t.Errorf("the service's product = %q %q %q, %v", product, version, distroName, err)
	}

	digest := strings.Repeat("a", 64)
	for _, put := range []struct {
		rec    cve.Record
		source string
	}{
		{cve.Record{ID: "CVE-2026-60001", Affected: []cve.Affected{{Vendor: "F5", Product: "NGINX", Constraint: ">= 1.27.0, < 1.27.5"}}}, cve.FormatCVE5},
		{cve.Record{ID: "CVE-2026-60002", Affected: []cve.Affected{{Product: "openssh", Ecosystem: "Debian:12", Constraint: "< 1:9.2p1-2+deb12u4"}}}, cve.FormatOSV},
		{cve.Record{ID: "CVE-2026-60003", Affected: []cve.Affected{{Product: "postgresql-15", Constraint: "< 15.6"}}}, cve.FormatOSV},
	} {
		if err := cves.Put(ctx, put.rec, CVEImport{Source: put.source, SHA256: digest}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Exec(ctx, `INSERT INTO harness.cve_assertions (engagement_id, cve_id, product, canonical, constraint_text, asserted_by)
		VALUES ($1, 'CVE-2026-60004', 'nginx', 'nginx', '< 1.28', 'agent')`, a); err != nil {
		t.Fatal(err)
	}

	type row struct {
		cve        string
		service    int64
		confidence string
		source     string
	}
	read := func(eng int64) map[row]string {
		t.Helper()
		out := map[row]string{}
		rows, err := pool.Query(ctx, `SELECT cve_id, service_id, confidence, basis->>'source', status FROM harness.cve_matches WHERE engagement_id = $1`, eng)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var r row
			var status string
			if err := rows.Scan(&r.cve, &r.service, &r.confidence, &r.source, &status); err != nil {
				t.Fatal(err)
			}
			out[r] = status
		}
		return out
	}

	if n, err := matches.Correlate(ctx, a); err != nil || n != 5 {
		t.Fatalf("correlate = %d, %v; want 5", n, err)
	}
	// The assertion (< 1.28) covers both nginx services; the unknown
	// appliance and the PostgreSQL record match nothing.
	want := map[row]string{
		{"CVE-2026-60001", inRange, cve.VersionInRange, "cve5"}:         "open",
		{"CVE-2026-60001", outOfRange, cve.VersionOutOfRange, "cve5"}:   "open",
		{"CVE-2026-60002", distro, cve.ProductOnly, "osv"}:              "open",
		{"CVE-2026-60004", inRange, cve.VersionInRange, "assertion"}:    "open",
		{"CVE-2026-60004", outOfRange, cve.VersionInRange, "assertion"}: "open",
	}
	if got := read(a); !mapsEqual(got, want) {
		t.Errorf("engagement A's matches = %v\nwant %v", got, want)
	}
	if _, err := matches.Correlate(ctx, b); err != nil {
		t.Fatal(err)
	}
	if got := read(b); !mapsEqual(got, map[row]string{{"CVE-2026-60001", other, cve.VersionInRange, "cve5"}: "open"}) {
		t.Errorf("engagement B's matches = %v: another engagement's assertion must not reach it", got)
	}
	for r := range read(a) {
		if r.service == unknown {
			t.Errorf("a service of no known product matched %s", r.cve)
		}
	}

	// The operator's triage outlives a re-correlation; an open match that no
	// longer holds is dropped.
	if _, err := pool.Exec(ctx, `UPDATE harness.cve_matches SET status = 'dismissed' WHERE engagement_id = $1 AND cve_id = 'CVE-2026-60002'`, a); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM harness.cve_sources`); err != nil {
		t.Fatal(err)
	}
	if n, err := matches.Correlate(ctx, a); err != nil || n != 2 {
		t.Fatalf("re-correlate = %d, %v; want the assertion's two", n, err)
	}
	got := read(a)
	if got[row{"CVE-2026-60002", distro, cve.ProductOnly, "osv"}] != "dismissed" || len(got) != 3 {
		t.Errorf("after the imported data went: %v; want the dismissed match kept and the assertion's two", got)
	}

	var runs int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM harness.tool_runs`).Scan(&runs); err != nil || runs != 0 {
		t.Errorf("correlation ran %d tool(s), %v; it must send nothing anywhere", runs, err)
	}
	open, err := matches.OpenEngagements(ctx)
	if err != nil || len(open) < 2 {
		t.Errorf("open engagements = %v, %v", open, err)
	}
	var none *CVEMatches
	if _, err := none.Correlate(ctx, a); err == nil {
		t.Error("a nil store correlated")
	}
	if _, err := none.OpenEngagements(ctx); err == nil {
		t.Error("a nil store listed engagements")
	}
	if NewCVEMatches(nil) != nil {
		t.Error("a store without a pool")
	}
}

func mapsEqual[K comparable, V comparable](a, b map[K]V) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

func TestCVEMatchesReadsAndAssertions(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool := newTestPool(t)
	engs := NewEngagements(pool)
	engs.SetTargets(NewTargets(pool))
	hosts, cves, matches := NewDiscoveredHosts(pool), NewCVEs(pool), NewCVEMatches(pool)
	eng, err := engs.Start(ctx, Engagement{Name: "cve-reads", Target: "reads.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	other, err := engs.Start(ctx, Engagement{Name: "cve-reads-other", Target: "other.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	h, err := hosts.UpsertHost(ctx, eng.ID, "198.51.100.20", "", "test")
	if err != nil {
		t.Fatal(err)
	}
	for port, version := range map[int]string{80: "nginx 1.27.3", 8080: "nginx 1.30.0", 22: "OpenSSH 9.2p1 Debian 2+deb12u3"} {
		if _, err := hosts.UpsertService(ctx, h, port, "tcp", "", version, ""); err != nil {
			t.Fatal(err)
		}
	}
	score := 9.8
	if err := cves.Put(ctx, cve.Record{ID: "CVE-2026-70001", Summary: "Request smuggling", Affected: []cve.Affected{{Vendor: "F5", Product: "NGINX", Constraint: "< 1.28"}},
		Severities: []cve.Severity{{Kind: "cvssv3_1", Score: &score, Vector: "CVSS:3.1/AV:N"}}}, CVEImport{Source: cve.FormatCVE5, SHA256: strings.Repeat("e", 64), ImportedBy: "op"}); err != nil {
		t.Fatal(err)
	}
	for name, a := range map[string]CVEAssertion{
		"not a CVE id":           {EngagementID: eng.ID, CVE: "GHSA-1", Product: "openssh", Constraint: "< 10"},
		"an unknown product":     {EngagementID: eng.ID, CVE: "CVE-2026-70002", Product: "Some Appliance", Constraint: "< 10"},
		"a range it cannot read": {EngagementID: eng.ID, CVE: "CVE-2026-70002", Product: "openssh", Constraint: "before ten"},
	} {
		if err := matches.Assert(ctx, a); err == nil {
			t.Errorf("%s was kept", name)
		}
	}
	for _, c := range []string{"< 9.0", "< 9.3"} {
		if err := matches.Assert(ctx, CVEAssertion{EngagementID: eng.ID, CVE: "CVE-2026-70002", Vendor: "OpenBSD", Product: "OpenSSH", Constraint: c, Reference: "advisory", AssertedBy: "agent:c1"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := matches.Correlate(ctx, eng.ID); err != nil {
		t.Fatal(err)
	}

	list := func(in ListCVEMatches) []string {
		t.Helper()
		ms, err := matches.List(ctx, eng.ID, in)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, m := range ms {
			out = append(out, fmt.Sprintf("%s %d %s", m.CVE, m.Port, m.Confidence))
		}
		return out
	}
	if got := list(ListCVEMatches{}); !slices.Equal(got, []string{"CVE-2026-70001 80 version_in_range", "CVE-2026-70002 22 product_only"}) {
		t.Errorf("default matches = %v", got)
	}
	if got := list(ListCVEMatches{MinConfidence: cve.VersionOutOfRange}); len(got) != 3 || got[2] != "CVE-2026-70001 8080 version_out_of_range" {
		t.Errorf("every match = %v", got)
	}
	if got := list(ListCVEMatches{MinConfidence: cve.VersionInRange, CVE: "CVE-2026-70001"}); len(got) != 1 {
		t.Errorf("in range, one CVE = %v", got)
	}
	if got := list(ListCVEMatches{Limit: 1}); len(got) != 1 {
		t.Errorf("limit 1 = %v", got)
	}
	if _, err := matches.List(ctx, eng.ID, ListCVEMatches{MinConfidence: "sure"}); !errors.Is(err, ErrConfidence) {
		t.Errorf("an unknown confidence = %v", err)
	}
	if ms, _ := matches.List(ctx, eng.ID, ListCVEMatches{CVE: "CVE-2026-70001"}); len(ms) != 1 || ms[0].Summary != "Request smuggling" ||
		ms[0].Address != "198.51.100.20" || ms[0].Product != "nginx" || ms[0].ProductVersion != "1.27.3" || ms[0].Status != "open" {
		t.Errorf("a match reads %+v", ms)
	}

	d, err := cves.Get(ctx, "CVE-2026-70001", 0)
	if err != nil || d.Summary != "Request smuggling" || d.SummarySource != "cve5" || len(d.Sources) != 1 || d.Sources[0].ImportedBy != "op" ||
		len(d.Affected) != 1 || d.Affected[0].Canonical != "nginx" || len(d.Severities) != 1 || *d.Severities[0].Score != 9.8 {
		t.Errorf("an imported CVE = %+v, %v", d, err)
	}
	asserted, err := cves.Get(ctx, "CVE-2026-70002", eng.ID)
	if err != nil || len(asserted.Sources) != 0 || len(asserted.Assertions) != 1 || asserted.Assertions[0].Constraint != "< 9.3" {
		t.Errorf("an asserted CVE = %+v, %v; want only the latest assertion", asserted, err)
	}
	if _, err := cves.Get(ctx, "CVE-2026-70002", other.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("another engagement's assertion was shown: %v", err)
	}
	if _, err := cves.Get(ctx, "CVE-2026-79999", 0); !errors.Is(err, ErrNotFound) {
		t.Errorf("an unknown CVE = %v", err)
	}
	// Triage: promote the in-range match, dismiss the distro one.
	ms, err := matches.List(ctx, eng.ID, ListCVEMatches{})
	if err != nil || len(ms) != 2 {
		t.Fatalf("matches = %+v, %v", ms, err)
	}
	if err := NewExploitIntel(pool).PutKEV(ctx, []cve.KEVEntry{{CVE: "CVE-2026-70001", Added: "2026-03-01"}}, "2026-04-02", strings.Repeat("f", 64)); err != nil {
		t.Fatal(err)
	}
	promoted, err := matches.Promote(ctx, eng.ID, ms[0].ID, "alice")
	if err != nil || promoted.Status != "promoted" || promoted.FindingID == nil || promoted.DecidedBy != "alice" || !promoted.KEV {
		t.Fatalf("promote = %+v, %v", promoted, err)
	}
	f, err := engs.GetFinding(ctx, *promoted.FindingID)
	if err != nil || !strings.HasPrefix(f.Title, "CVE-2026-70001 may affect nginx 1.27.3 on 198.51.100.20:80/tcp") || f.Severity != "CRITICAL" ||
		f.CVSSScore == nil || *f.CVSSScore != 9.8 || f.Evidence["target"] != "198.51.100.20" {
		t.Errorf("the promoted finding = %+v, %v", f, err)
	}
	if got := FindingCVEs(f); !slices.Equal(got, []string{"CVE-2026-70001"}) {
		t.Errorf("the finding names %v", got)
	}
	if rec, err := NewFindingPriority(pool).Recompute(ctx, f.ID); err != nil || rec.Current.Inputs.Exploitation != priority.ExploitationActive {
		t.Errorf("the promoted finding's exploitation = %v, %v; want active", rec.Current.Inputs.Exploitation, err)
	}
	if _, err := matches.Promote(ctx, eng.ID, ms[0].ID, "bob"); !errors.Is(err, ErrMatchTriaged) {
		t.Errorf("promoting twice = %v", err)
	}
	dismissed, err := matches.Dismiss(ctx, eng.ID, ms[1].ID, "alice", "backported fix confirmed")
	if err != nil || dismissed.Status != "dismissed" || dismissed.DecisionNote != "backported fix confirmed" || dismissed.FindingID != nil {
		t.Errorf("dismiss = %+v, %v", dismissed, err)
	}
	if _, err := matches.Dismiss(ctx, eng.ID, ms[1].ID, "alice", ""); !errors.Is(err, ErrMatchTriaged) {
		t.Errorf("dismissing twice = %v", err)
	}
	for name, fn := range map[string]func() error{
		"dismiss another engagement's match": func() error { _, err := matches.Dismiss(ctx, other.ID, ms[1].ID, "x", ""); return err },
		"promote a missing match":            func() error { _, err := matches.Promote(ctx, eng.ID, 1<<40, "x"); return err },
		"get a missing match":                func() error { _, err := matches.Get(ctx, eng.ID, 1<<40); return err },
	} {
		if err := fn(); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s = %v, want ErrNotFound", name, err)
		}
	}
	if _, err := matches.Correlate(ctx, eng.ID); err != nil {
		t.Fatal(err)
	}
	if after, _ := matches.List(ctx, eng.ID, ListCVEMatches{}); len(after) != 2 || after[0].Status != "promoted" || after[1].Status != "dismissed" {
		t.Errorf("after a re-correlation = %+v; the triage must stand", after)
	}
	for score, want := range map[float64]string{9.1: "CRITICAL", 7: "HIGH", 4.2: "MEDIUM", 0.1: "LOW", 0: "INFO"} {
		if got := severityOf(score); got != want {
			t.Errorf("severityOf(%v) = %s", score, got)
		}
	}

	var none *CVEMatches
	if _, err := none.List(ctx, 1, ListCVEMatches{}); err == nil {
		t.Error("a nil store listed")
	}
	if _, err := none.Get(ctx, 1, 1); err == nil {
		t.Error("a nil store read a match")
	}
	if _, err := none.Dismiss(ctx, 1, 1, "x", ""); err == nil {
		t.Error("a nil store dismissed")
	}
	if _, err := none.Promote(ctx, 1, 1, "x"); err == nil {
		t.Error("a nil store promoted")
	}
	if err := none.Assert(ctx, CVEAssertion{}); err == nil {
		t.Error("a nil store asserted")
	}
	var noCVEs *CVEs
	if _, err := noCVEs.Get(ctx, "CVE-2026-70001", 0); err == nil {
		t.Error("a nil store read")
	}
}
