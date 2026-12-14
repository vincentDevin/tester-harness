package assetgraph

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"tester-harness/internal/assets"
	"tester-harness/internal/sandbox"
)

var update = flag.Bool("update", false, "rewrite the golden graph")

// facts are one engagement's records: a scope domain, what OSINT and
// discovery found, and findings and attempts, some of which no host
// accounts for.
func facts() Facts {
	return Facts{
		EngagementID: 7,
		Domains:      []string{"Example.com.", "example.com", " "},
		Subdomains:   []string{"app.example.com", "mail.example.com", "other.test", "APP.example.com"},
		URLs:         []string{"https://app.example.com/login", "https://cdn.example.net/x", " "},
		Hosts: []Host{
			{ID: 1, Address: "192.0.2.10", Hostname: "App.Example.com", Services: []Service{
				{Port: 443, Proto: "tcp", Name: "https", Version: "nginx 1.27.3"},
				{Port: 22, Proto: "tcp", Name: "ssh"},
			}},
			{ID: 2, Address: "192.0.2.20"},
		},
		Findings: []Finding{
			{ID: 1, Title: "Stored XSS", Severity: "HIGH", Status: "confirmed", Target: "https://app.example.com/comments"},
			{ID: 2, Title: "Open SMB share", Severity: "MEDIUM", Status: "open", Target: "192.0.2.20"},
			{ID: 3, Title: "Exposed admin panel", Severity: "HIGH", Status: "open", Target: "198.51.100.7"},
			{ID: 4, Title: "No target recorded", Severity: "LOW", Status: "open"},
			{ID: 5, Title: "Debug port", Severity: "LOW", Status: "open", Target: "app.example.com:8080"},
		},
		Attempts: []Attempt{
			{ID: 1, FindingID: 1, Target: "app.example.com:22", Technique: "ssh/bruteforce", Outcome: "refused"},
			{ID: 2, Technique: "xss/stored", Outcome: "planned"},
			{ID: 3, FindingID: 1, Technique: "xss/stored", Outcome: "succeeded", Proven: true},
		},
		Links: []Link{
			{From: 1, To: 2, Relation: "pivots_to", Note: "same session"},
			{From: 1, To: 99, Relation: "pivots_to"},
		},
		Classes: []assets.Class{{Match: sandbox.Targets{Hostnames: []string{"app.example.com"}}, Criticality: assets.CrownJewel}},
	}
}

// The same records give the same graph, byte for byte.
func TestGoldenGraph(t *testing.T) {
	t.Parallel()
	got, err := json.MarshalIndent(Derive(facts()), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	path := filepath.Join("testdata", "graph.golden.json")
	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("graph differs from %s; run with -update to see the change:\n%s", path, got)
	}

	// The records' order does not matter.
	f := facts()
	slices.Reverse(f.Hosts)
	slices.Reverse(f.Findings)
	slices.Reverse(f.Subdomains)
	again, _ := json.MarshalIndent(Derive(f), "", "  ")
	if !bytes.Equal(append(again, '\n'), want) {
		t.Error("the same records in another order gave another graph")
	}
}

// Nothing is dropped: a finding or attempt no host accounts for is kept,
// marked unattached; a name or URL with no host is too.
func TestUnattachedNodesAreKept(t *testing.T) {
	t.Parallel()
	g := Derive(facts())
	node := func(id string) Node {
		t.Helper()
		i := slices.IndexFunc(g.Nodes, func(n Node) bool { return n.ID == id })
		if i < 0 {
			t.Fatalf("no node %s", id)
		}
		return g.Nodes[i]
	}
	for id, unattached := range map[string]bool{
		"finding:1": false, "finding:2": false, "finding:3": true, "finding:4": true, "finding:5": false,
		"attempt:1": false, "attempt:2": true, "attempt:3": false,
		"subdomain:app.example.com": false, "subdomain:mail.example.com": true, "subdomain:other.test": true,
		"url:https://app.example.com/login": false, "url:https://cdn.example.net/x": true,
	} {
		if n := node(id); n.Unattached != unattached {
			t.Errorf("%s unattached = %v, want %v", id, n.Unattached, unattached)
		}
	}
	if h := node("host:1"); h.Criticality != string(assets.CrownJewel) || h.Label != "app.example.com" {
		t.Errorf("host 1 = %+v", h)
	}
	if h := node("host:2"); h.Criticality != "" || h.Label != "192.0.2.20" {
		t.Errorf("host 2 = %+v", h)
	}
	edge := func(from, to, rule string) {
		t.Helper()
		if !slices.ContainsFunc(g.Edges, func(e Edge) bool { return e.From == from && e.To == to && e.Rule == rule }) {
			t.Errorf("no %s edge %s -> %s", rule, from, to)
		}
	}
	edge("finding:1", "service:1/443/tcp", RuleTargetService)
	edge("finding:2", "host:2", RuleTargetHost)
	edge("finding:5", "host:1", RuleTargetHost)
	edge("attempt:1", "service:1/22/tcp", RuleTargetService)
	edge("attempt:1", "finding:1", RuleFindingID)
	edge("subdomain:app.example.com", "domain:example.com", RuleLabelSuffix)
	edge("subdomain:app.example.com", "host:1", RuleHostname)
	edge("url:https://app.example.com/login", "host:1", RuleURLHost)
	edge("finding:1", "finding:2", RuleKillChain)
	if slices.ContainsFunc(g.Edges, func(e Edge) bool { return e.To == "finding:99" }) {
		t.Error("a link to a finding the engagement does not have was drawn")
	}

	empty := Derive(Facts{EngagementID: 1})
	if empty.Nodes == nil || empty.Edges == nil || len(empty.Nodes) != 0 || empty.Notice == "" {
		t.Errorf("an empty graph = %+v", empty)
	}
}
