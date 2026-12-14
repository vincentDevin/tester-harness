package osint

import (
	"context"
	"strings"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/mcp"
	"tester-harness/internal/testkit/pgtest"
	"tester-harness/internal/toolapi"
)

const whoisFixture = `Domain Name: EXAMPLE.COM
Registrar: Example Registrar, Inc.
Creation Date: 1995-08-14T04:00:00Z
Registry Expiry Date: 2030-08-13T04:00:00Z
Name Server: NS1.EXAMPLE.COM
Name Server: ns2.example.com
`

func TestFullLightSweepPersistsAndPublishes(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	engagements := pgdb.NewEngagements(pool)
	engagements.SetTargets(pgdb.NewTargets(pool))
	hosts := pgdb.NewDiscoveredHosts(pool)
	assets := pgdb.NewOSINTAssets(pool)
	notes := pgdb.NewResearchNotes(pool)
	eng, err := engagements.Start(ctx, pgdb.Engagement{
		Name: "ingest", Target: "example.com",
		Scope: []byte(`{"hostnames":["example.com",".example.com"],"cidrs":["198.51.100.0/24"]}`),
	})
	if err != nil {
		t.Fatal(err)
	}

	srv := mcp.NewServer(zap.NewNop())
	reg := func(name string, fn func(map[string]any) *toolapi.ToolResult) {
		srv.RegisterTool(toolapi.Tool{Name: name}, func(_ context.Context, a map[string]any) (*toolapi.ToolResult, error) {
			return fn(a), nil
		})
	}
	reg("subfinder", func(map[string]any) *toolapi.ToolResult { return textResult("www.example.com\n") })
	reg("crt_sh", func(map[string]any) *toolapi.ToolResult {
		return textResult(`[{"name_value":"api.example.com\nunrelated.test"}]`)
	})
	reg("waybackurls", func(map[string]any) *toolapi.ToolResult {
		return textResult("https://old.example.com/a\nhttps://example.com/b\n")
	})
	reg("gau", func(map[string]any) *toolapi.ToolResult { return textResult("") })
	reg("whois", func(a map[string]any) *toolapi.ToolResult {
		if a["target"] != "example.com" {
			t.Errorf("whois args = %v", a)
		}
		return textResult(whoisFixture)
	})
	reg("dns_lookup", func(a map[string]any) *toolapi.ToolResult {
		name, _ := a["domain"].(string)
		switch {
		case name == "example.com":
			return textResult("example.com. 300 IN A 198.51.100.1\nexample.com. 300 IN A 203.0.113.9\n" +
				"example.com. 300 IN NS ns1.example.com.\nexample.com. 300 IN MX 10 mail.example.com.\n")
		case strings.HasPrefix(name, wildcardProbePrefix):
			return textResult("")
		default:
			return textResult(name + ". 300 IN A 198.51.100.20\n")
		}
	})

	bus := &recordingBus{}
	sw := NewSweeper(srv, assets, hosts, notes, engagements, bus, nil)
	res, err := sw.SweepWithOptions(ctx, eng.ID, ModePassiveLight, SweepOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if res.StepErrors != 0 || res.Subdomains < 3 || res.URLs != 2 || res.OutOfScopeIPs != 1 {
		t.Errorf("result = %+v", res)
	}

	counts, err := assets.CountsByKind(ctx, eng.ID)
	if err != nil {
		t.Fatal(err)
	}
	if counts["subdomain"] != 4 || counts["url"] != 2 || counts[assetOutOfScopeIP] != 1 {
		t.Errorf("asset counts = %v; want www, api, old and the apex (unrelated.test dropped), 2 urls", counts)
	}

	got, err := hosts.ListByEngagement(ctx, eng.ID)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, h := range got {
		seen[h.Address] = true
	}
	if !seen["198.51.100.1"] || !seen["198.51.100.20"] || seen["203.0.113.9"] {
		t.Errorf("hosts = %v", seen)
	}

	all, err := notes.List(ctx, eng.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	byTopic := map[string]string{}
	for _, n := range all {
		byTopic[n.Topic] = n.Body
	}
	if b := byTopic["whois:example.com"]; !strings.Contains(b, "Example Registrar, Inc.") ||
		!strings.Contains(b, "1995-08-14") || !strings.Contains(b, "ns1.example.com, ns2.example.com") {
		t.Errorf("whois note = %q", b)
	}
	if b := byTopic["dns:example.com"]; !strings.Contains(b, "NS: ns1.example.com") || !strings.Contains(b, "MX:") {
		t.Errorf("dns note = %q", b)
	}
	if b := byTopic["osint-sweeps"]; !strings.Contains(b, "Mode `passive+light-active`") || !strings.Contains(b, "Subdomains resolved:") {
		t.Errorf("summary note = %q", b)
	}

	var sweeps, hostEvents int
	for _, ev := range bus.evs {
		switch ev.Type {
		case events.TypeOSINTSweep:
			sweeps++
			if ev.Status != events.StatusCompleted || ev.EngagementID != eng.ID {
				t.Errorf("sweep event = %+v", ev)
			}
		case events.TypeDiscoveryHost:
			hostEvents++
		}
	}
	if sweeps != 1 || hostEvents < 2 {
		t.Errorf("sweep events %d, host events %d", sweeps, hostEvents)
	}

	// An empty WHOIS record adds no note.
	if n := sw.ingestWhois(ctx, eng.ID, "empty.example.com", "no fields here"); n != 0 {
		t.Errorf("empty whois ingest = %d", n)
	}
}

func TestSweepReportsNoteStoreFailures(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	notes := pgdb.NewResearchNotes(pool)
	pool.Close()
	core, logs := observer.New(zap.WarnLevel)
	sw := NewSweeper(nil, nil, nil, notes, nil, nil, zap.New(core))
	res := &SweepResult{EngagementID: 1, Mode: ModePassiveOnly}
	if n := sw.ingestDNS(ctx, 1, "dns_lookup", "example.com", "example.com. 300 IN NS ns1.example.com.\n", res); n != 0 {
		t.Errorf("ingestDNS host count = %d, want 0", n)
	}
	sw.writeSummary(ctx, SweepResult{EngagementID: 1, Mode: ModePassiveOnly})
	if logs.FilterMessage("osint: append dns note failed").Len() != 1 {
		t.Errorf("warnings = %v, want the DNS-note failure", logs.All())
	}
	if logs.FilterMessage("osint: append sweep summary failed").Len() != 1 {
		t.Errorf("warnings = %v, want the sweep-summary failure", logs.All())
	}
}
