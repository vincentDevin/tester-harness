package osint

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/mcp"
	"tester-harness/internal/testkit/pgtest"
	"tester-harness/internal/toolapi"
)

// dnsAnswers is the scripted resolver: name -> A records.
var dnsAnswers = map[string][]string{
	"example.com":      {"198.51.100.1"},
	"www.example.com":  {"198.51.100.10"},
	"api.example.com":  {"198.51.100.11", "203.0.113.7"},
	"cdn.example.com":  {"203.0.113.50"},
	"junk.example.com": {"198.51.100.99"}, // matches the wildcard answer
}

func resolverServer(t *testing.T, lookups *[]string) *mcp.Server {
	t.Helper()
	var mu sync.Mutex
	srv := mcp.NewServer(zap.NewNop())
	text := func(s string) *toolapi.ToolResult {
		return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: s}}}
	}
	srv.RegisterTool(toolapi.Tool{Name: "subfinder"}, func(context.Context, map[string]any) (*toolapi.ToolResult, error) {
		return text("www.example.com\napi.example.com\ncdn.example.com\njunk.example.com\n"), nil
	})
	srv.RegisterTool(toolapi.Tool{Name: "gau"}, func(context.Context, map[string]any) (*toolapi.ToolResult, error) {
		return text("https://api.example.com/v1/users\n"), nil
	})
	for _, name := range []string{"crt_sh", "waybackurls", "whois"} {
		srv.RegisterTool(toolapi.Tool{Name: name}, func(context.Context, map[string]any) (*toolapi.ToolResult, error) {
			return text(""), nil
		})
	}
	srv.RegisterTool(toolapi.Tool{Name: "dns_lookup"}, func(_ context.Context, args map[string]any) (*toolapi.ToolResult, error) {
		name, _ := args["domain"].(string)
		mu.Lock()
		*lookups = append(*lookups, name)
		mu.Unlock()
		ips := dnsAnswers[name]
		if strings.HasPrefix(name, wildcardProbePrefix) {
			ips = []string{"198.51.100.99"}
		}
		var b strings.Builder
		for _, ip := range ips {
			fmt.Fprintf(&b, "%s. 300 IN A %s\n", name, ip)
		}
		return text(b.String()), nil
	})
	return srv
}

func TestLightSweepResolvesDiscoveredSubdomains(t *testing.T) {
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
	start := func(name string) int64 {
		eng, err := engagements.Start(ctx, pgdb.Engagement{
			Name: name, Target: "example.com",
			Scope: []byte(`{"hostnames":["example.com",".example.com"],"cidrs":["198.51.100.0/24"]}`),
		})
		if err != nil {
			t.Fatal(err)
		}
		return eng.ID
	}

	t.Run("full resolution", func(t *testing.T) {
		id := start("resolve-full")
		var lookups []string
		sw := NewSweeper(resolverServer(t, &lookups), assets, hosts, nil, engagements, nil, nil)
		res, err := sw.SweepWithOptions(ctx, id, ModePassiveLight, SweepOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if res.SubdomainsResolved != 3 || res.WildcardFiltered != 1 || res.OutOfScopeIPs != 2 || res.ResolveSkipped != 0 {
			t.Errorf("resolved %d, wildcard %d, out-of-scope %d, skipped %d; want 3, 1, 2, 0",
				res.SubdomainsResolved, res.WildcardFiltered, res.OutOfScopeIPs, res.ResolveSkipped)
		}
		got, err := hosts.ListByEngagement(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		var addrs []string
		for _, h := range got {
			addrs = append(addrs, h.Address)
		}
		sort.Strings(addrs)
		if strings.Join(addrs, ",") != "198.51.100.1,198.51.100.10,198.51.100.11" {
			t.Errorf("discovered hosts = %v; want only in-scope, non-wildcard addresses", addrs)
		}
		out, err := assets.ListByEngagement(ctx, id, assetOutOfScopeIP)
		if err != nil {
			t.Fatal(err)
		}
		var oos []string
		for _, a := range out {
			oos = append(oos, a.Value)
		}
		sort.Strings(oos)
		if strings.Join(oos, ",") != "203.0.113.50,203.0.113.7" {
			t.Errorf("out-of-scope assets = %v", oos)
		}
	})

	t.Run("cap keeps the most corroborated", func(t *testing.T) {
		id := start("resolve-cap")
		var lookups []string
		sw := NewSweeper(resolverServer(t, &lookups), assets, hosts, nil, engagements, nil, nil)
		res, err := sw.SweepWithOptions(ctx, id, ModePassiveLight, SweepOptions{ResolveLimit: 1})
		if err != nil {
			t.Fatal(err)
		}
		if res.ResolveSkipped != 3 || res.SubdomainsResolved != 1 {
			t.Errorf("skipped %d resolved %d; want 3 and 1", res.ResolveSkipped, res.SubdomainsResolved)
		}
		var subLookups []string
		for _, l := range lookups {
			if l != "example.com" && !strings.HasPrefix(l, wildcardProbePrefix) {
				subLookups = append(subLookups, l)
			}
		}
		if len(subLookups) != 1 || subLookups[0] != "api.example.com" {
			t.Errorf("resolved %v; want only api.example.com (found by subfinder and gau)", subLookups)
		}
	})

	t.Run("passive-only sends no DNS", func(t *testing.T) {
		id := start("resolve-passive")
		var lookups []string
		sw := NewSweeper(resolverServer(t, &lookups), assets, hosts, nil, engagements, nil, nil)
		if _, err := sw.SweepWithOptions(ctx, id, ModePassiveOnly, SweepOptions{}); err != nil {
			t.Fatal(err)
		}
		if len(lookups) != 0 {
			t.Errorf("passive-only made DNS lookups: %v", lookups)
		}
	})
}
