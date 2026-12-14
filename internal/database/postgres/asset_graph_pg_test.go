package postgres

import (
	"context"
	"errors"
	"slices"
	"testing"

	"tester-harness/internal/assetgraph"
)

// The engagement's asset graph is derived from what it recorded: its scope's
// domains, OSINT, discovery, findings, attempts, declared links and asset
// classes, and nothing of another engagement's.
func TestAssetGraphOfAnEngagement(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRoEFixture(t)
	eng := f.start(t, "graph", EngagementInProgress)
	other := f.start(t, "other", EngagementInProgress)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := f.pool.Exec(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE harness.engagements SET scope = '{"hostnames": ["*.example.com", "192.0.2.10"]}' WHERE id = $1`, eng.ID)
	exec(`INSERT INTO harness.osint_assets (engagement_id, kind, value) VALUES ($1, 'subdomain', 'app.example.com'),
		($1, 'url', 'https://app.example.com/login'), ($1, 'email', 'admin@example.com')`, eng.ID)
	var host int64
	if err := f.pool.QueryRow(ctx, `INSERT INTO harness.discovered_hosts (engagement_id, address, hostname) VALUES ($1, '192.0.2.10', 'app.example.com')
		RETURNING id`, eng.ID).Scan(&host); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO harness.discovered_services (host_id, port, service, version) VALUES ($1, 443, 'https', 'nginx 1.27.3')`, host)
	exec(`INSERT INTO harness.discovered_hosts (engagement_id, address) VALUES ($1, '198.51.100.9')`, other.ID)
	xss, _, err := f.engs.RecordFinding(ctx, RecordFindingInput{EngagementID: eng.ID, TargetID: eng.TargetID, Title: "Stored XSS",
		Severity: "HIGH", Fingerprint: "fp-xss", Evidence: map[string]any{"target": " https://app.example.com/comments "}})
	if err != nil {
		t.Fatal(err)
	}
	loose, _, err := f.engs.RecordFinding(ctx, RecordFindingInput{EngagementID: eng.ID, TargetID: eng.TargetID, Title: "Exposed panel",
		Severity: "LOW", Fingerprint: "fp-panel", Evidence: map[string]any{"target": "203.0.113.5"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.engs.RecordFinding(ctx, RecordFindingInput{EngagementID: other.ID, TargetID: other.TargetID,
		Title: "another engagement's finding", Severity: "LOW", Fingerprint: "fp-other"}); err != nil {
		t.Fatal(err)
	}
	if _, err := NewExploitAttempts(f.pool).Record(ctx, RecordAttemptInput{EngagementID: eng.ID, FindingID: &xss,
		TargetAsset: "app.example.com:443", Technique: "xss/stored", Mode: AttemptModeDryRun, Outcome: OutcomePlanned}); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO harness.kill_chain_edges (engagement_id, from_finding_id, to_finding_id, relation, notes) VALUES ($1, $2, $3, 'pivots_to', NULL)`,
		eng.ID, xss, loose)
	exec(`INSERT INTO harness.asset_classes (engagement_id, match, criticality, created_by) VALUES ($1, '{"hostnames": ["app.example.com"]}', 'crown_jewel', 'alice')`, eng.ID)

	g, err := f.engs.AssetGraph(ctx, eng.ID)
	if err != nil {
		t.Fatal(err)
	}
	node := func(id string) assetgraph.Node {
		t.Helper()
		i := slices.IndexFunc(g.Nodes, func(n assetgraph.Node) bool { return n.ID == id })
		if i < 0 {
			t.Fatalf("no node %s in %+v", id, g.Nodes)
		}
		return g.Nodes[i]
	}
	edge := func(from, to, rule string) {
		t.Helper()
		if !slices.ContainsFunc(g.Edges, func(e assetgraph.Edge) bool { return e.From == from && e.To == to && e.Rule == rule }) {
			t.Errorf("no %s edge %s -> %s in %+v", rule, from, to, g.Edges)
		}
	}
	hostNode := node("host:" + itoa(host))
	if g.EngagementID != eng.ID || hostNode.Criticality != "crown_jewel" || node("finding:"+itoa(loose)).Unattached != true ||
		node("finding:"+itoa(xss)).Target != "https://app.example.com/comments" {
		t.Errorf("graph = %+v", g)
	}
	node("domain:example.com")
	edge("subdomain:app.example.com", "domain:example.com", assetgraph.RuleLabelSuffix)
	edge("subdomain:app.example.com", "host:"+itoa(host), assetgraph.RuleHostname)
	edge("url:https://app.example.com/login", "host:"+itoa(host), assetgraph.RuleURLHost)
	edge("finding:"+itoa(xss), "service:"+itoa(host)+"/443/tcp", assetgraph.RuleTargetService)
	edge("finding:"+itoa(xss), "finding:"+itoa(loose), assetgraph.RuleKillChain)
	for _, n := range g.Nodes {
		if n.Label == "another engagement's finding" || n.Address == "198.51.100.9" || n.Label == "admin@example.com" {
			t.Errorf("the graph holds %+v", n)
		}
	}

	if _, err := f.engs.AssetGraph(ctx, 1<<40); !errors.Is(err, ErrNotFound) {
		t.Errorf("an unknown engagement = %v", err)
	}
	var none *Engagements
	if _, err := none.AssetGraph(ctx, eng.ID); err == nil {
		t.Error("a nil store derived a graph")
	}
	f.pool.Close()
	if _, err := f.engs.AssetGraph(ctx, eng.ID); err == nil {
		t.Error("a closed pool derived a graph")
	}
}
