package report

import (
	"strings"
	"testing"

	"tester-harness/internal/assetgraph"
)

// The technical report lists each host with its services and the findings
// and attempts whose targets name them, then what no host accounts for.
func TestHostsAndServicesSection(t *testing.T) {
	t.Parallel()
	g := assetgraph.Derive(assetgraph.Facts{
		EngagementID: 7,
		Hosts: []assetgraph.Host{{ID: 1, Address: "192.0.2.10", Hostname: "app.example.com",
			Services: []assetgraph.Service{{Port: 443, Proto: "tcp", Name: "https", Version: "nginx 1.27.3"}}}},
		Findings: []assetgraph.Finding{
			{ID: 1, Title: "Stored XSS | comments", Target: "https://app.example.com/comments"},
			{ID: 2, Title: "Weak SSH ciphers", Target: "192.0.2.10"},
			{ID: 3, Title: "Exposed panel", Target: "198.51.100.7"},
		},
		Attempts: []assetgraph.Attempt{{ID: 4, Target: "app.example.com:443", Technique: "xss/stored", Outcome: "succeeded"}},
	})
	var b strings.Builder
	writeHostsAndServices(&b, Report{AssetGraph: &g})
	got := b.String()
	for _, want := range []string{
		"## Hosts & services",
		"### `app.example.com` (`192.0.2.10`)",
		"| 443/tcp https nginx 1.27.3 | finding #1 Stored XSS \\| comments | attempt #4 xss/stored (succeeded) |",
		"| _the host itself_ | finding #2 Weak SSH ciphers | — |",
		"**Not tied to a host:** finding #3 Exposed panel.",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the section is missing %q:\n%s", want, got)
		}
	}

	b.Reset()
	writeHostsAndServices(&b, Report{})
	if b.Len() != 0 {
		t.Errorf("a report with no graph wrote %q", b.String())
	}
	bare := assetgraph.Derive(assetgraph.Facts{Hosts: []assetgraph.Host{{ID: 2, Address: "192.0.2.20"}}})
	b.Reset()
	writeHostsAndServices(&b, Report{AssetGraph: &bare})
	if got := b.String(); !strings.Contains(got, "### `192.0.2.20`\n\nNo services were found on it") || strings.Contains(got, "| Service |") {
		t.Errorf("a host with nothing on it = %q", got)
	}
	b.Reset()
	empty := assetgraph.Derive(assetgraph.Facts{})
	writeHostsAndServices(&b, Report{AssetGraph: &empty})
	if got := b.String(); !strings.Contains(got, "Discovery recorded no hosts.") || strings.Contains(got, "Not tied") {
		t.Errorf("a graph with no hosts = %q", got)
	}
}
