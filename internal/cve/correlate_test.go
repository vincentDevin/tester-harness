package cve

import (
	"testing"

	"tester-harness/internal/svcprint"
)

func TestCorrelate(t *testing.T) {
	services := []Service{
		{ID: 1, Print: svcprint.Print{Product: "nginx", Version: "1.27.3"}},
		{ID: 2, Print: svcprint.Print{Product: "nginx", Version: "1.27.9"}},
		{ID: 3, Print: svcprint.Print{Product: "nginx"}},
		{ID: 4, Print: svcprint.Print{Product: "openssh", Version: "9.2p1", Distro: "debian"}},
		{ID: 5, Print: svcprint.Print{Product: "openssh", Version: "9.2p1", Distro: "ubuntu"}},
		{ID: 6, Print: svcprint.Print{Product: "redis", Version: "7.4.8"}},
		{ID: 7, Print: svcprint.Print{}},
		{ID: 8, Print: svcprint.Print{Product: "nginx", Version: "~"}},
	}
	claims := []Claim{
		{CVE: "CVE-2026-1", Source: "cve5", Product: "nginx", Constraint: ">= 1.27.0, < 1.27.5"},
		{CVE: "CVE-2026-2", Source: "osv", Product: "openssh", Ecosystem: "Debian:12", Constraint: "< 1:9.2p1-2+deb12u4"},
		{CVE: "CVE-2026-3", Source: "cve5", Product: "redis", Constraint: "< 7.4.0"},
		{CVE: "CVE-2026-3", Source: "osv", Product: "redis", Constraint: "< 7.4.9"},
		{CVE: "CVE-2026-4", Source: "cve5", Product: "postgresql", Constraint: "< 16.3"},
		{CVE: "CVE-2026-5", Source: "osv", Product: "nginx", Constraint: "not a range"},
	}
	got := map[[2]any]Match{}
	for _, m := range Correlate(services, claims) {
		got[[2]any{m.CVE, m.ServiceID}] = m
	}
	for _, tc := range []struct {
		cve    string
		svc    int64
		want   string
		source string
	}{
		{"CVE-2026-1", 1, VersionInRange, "cve5"},
		{"CVE-2026-1", 2, VersionOutOfRange, "cve5"},
		{"CVE-2026-1", 3, ProductOnly, "cve5"},
		{"CVE-2026-1", 8, ProductOnly, "cve5"},
		{"CVE-2026-2", 4, ProductOnly, "osv"},
		{"CVE-2026-2", 5, ProductOnly, "osv"},
		{"CVE-2026-3", 6, VersionInRange, "osv"},
	} {
		m, ok := got[[2]any{tc.cve, tc.svc}]
		if !ok {
			t.Errorf("%s on service %d: no match, want %s", tc.cve, tc.svc, tc.want)
			continue
		}
		if m.Confidence != tc.want || m.Basis.Source != tc.source || m.Basis.Reason == "" {
			t.Errorf("%s on service %d = %+v, want %s from %s", tc.cve, tc.svc, m, tc.want, tc.source)
		}
	}
	if len(got) != 7 {
		t.Errorf("%d matches, want 7: no postgresql service, no unproducted service, no unreadable range", len(got))
	}
	if m := got[[2]any{"CVE-2026-2", int64(4)}]; m.Basis.Reason != "a debian build: the banner shows the upstream version, not the package's" {
		t.Errorf("a build of the record's own distribution: %q", m.Basis.Reason)
	}
	if m := got[[2]any{"CVE-2026-2", int64(5)}]; m.Basis.Reason != "a ubuntu build: its fixes may be backported under the upstream version" {
		t.Errorf("another distribution's build: %q", m.Basis.Reason)
	}
	if m := got[[2]any{"CVE-2026-1", int64(8)}]; m.Basis.Reason != "the service's version cannot be ordered" {
		t.Errorf("an unorderable version: %q", m.Basis.Reason)
	}
	if Correlate(nil, claims) == nil || len(Correlate(services, nil)) != 0 {
		t.Error("an empty side matches nothing, as an empty list")
	}
	for eco, distro := range map[string]string{"Rocky Linux:9": "redhat", "AlmaLinux:9": "redhat", "Red Hat:9": "redhat", "Ubuntu:22.04": "ubuntu"} {
		if !sameDistro(eco, distro) {
			t.Errorf("%s is %s's own", eco, distro)
		}
	}
}
