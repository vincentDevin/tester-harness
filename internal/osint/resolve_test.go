package osint

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"go.uber.org/zap"

	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"
)

func TestPlanResolution(t *testing.T) {
	subs := map[string]map[string]bool{
		"example.com":     {"subfinder": true},
		"b.example.com":   {"subfinder": true},
		"a.example.com":   {"subfinder": true},
		"api.example.com": {"subfinder": true, "gau": true, "crt_sh": true},
		"dev.example.com": {"subfinder": true, "crt_sh": true},
	}
	got, skipped := planResolution(subs, []string{"example.com"}, 0)
	want := []string{"api.example.com", "dev.example.com", "a.example.com", "b.example.com"}
	if !reflect.DeepEqual(got, want) || skipped != 0 {
		t.Errorf("plan = %v skipped %d, want %v (most sources first, then name; apex excluded)", got, skipped, want)
	}
	got, skipped = planResolution(subs, []string{"example.com"}, 2)
	if !reflect.DeepEqual(got, want[:2]) || skipped != 2 {
		t.Errorf("capped plan = %v skipped %d", got, skipped)
	}
	if got, _ := planResolution(nil, nil, 5); len(got) != 0 {
		t.Errorf("empty plan = %v", got)
	}
}

func TestApexFor(t *testing.T) {
	apexes := []string{"example.com", "corp.example.com"}
	if got := apexFor("vpn.corp.example.com", apexes); got != "corp.example.com" {
		t.Errorf("longest apex = %q", got)
	}
	if got := apexFor("www.example.com", apexes); got != "example.com" {
		t.Errorf("apex = %q", got)
	}
	if got := apexFor("other.test", apexes); got != "" {
		t.Errorf("unrelated host apex = %q", got)
	}
}

func TestIPInScope(t *testing.T) {
	cidr := sandbox.Scope{CIDRs: []string{"198.51.100.0/24", "192.0.2.7"}, Deny: &sandbox.Targets{CIDRs: []string{"198.51.100.128/25"}}}
	hostOnly := sandbox.Scope{Hostnames: []string{"example.com"}, Deny: &sandbox.Targets{CIDRs: []string{"203.0.113.0/24"}}}
	cases := []struct {
		name string
		sc   sandbox.Scope
		ip   string
		want bool
	}{
		{"inside allow CIDR", cidr, "198.51.100.10", true},
		{"single-address entry", cidr, "192.0.2.7", true},
		{"outside allow CIDRs", cidr, "203.0.113.5", false},
		{"inside deny CIDR", cidr, "198.51.100.200", false},
		{"hostname scope keeps any address", hostOnly, "192.0.2.50", true},
		{"hostname scope still honours deny", hostOnly, "203.0.113.9", false},
		{"empty scope", sandbox.Scope{}, "192.0.2.1", true},
		{"not an address", cidr, "nope", false},
	}
	for _, tc := range cases {
		if got := ipInScope(tc.sc, tc.ip); got != tc.want {
			t.Errorf("%s: ipInScope(%s) = %v, want %v", tc.name, tc.ip, got, tc.want)
		}
	}
}

func TestOnlyWildcard(t *testing.T) {
	wc := map[string]bool{"198.51.100.99": true}
	if !onlyWildcard([]string{"198.51.100.99"}, wc) {
		t.Error("an answer of only wildcard addresses is a wildcard")
	}
	if onlyWildcard([]string{"198.51.100.99", "198.51.100.10"}, wc) {
		t.Error("a real address alongside the wildcard is kept")
	}
	if onlyWildcard([]string{"198.51.100.99"}, nil) || onlyWildcard(nil, wc) {
		t.Error("no wildcard set or no answer is never a wildcard")
	}
}

func TestResolveSubdomainsCountsFailedLookups(t *testing.T) {
	srv := mcp.NewServer(zap.NewNop())
	srv.RegisterTool(toolapi.Tool{Name: "dns_lookup"}, func(_ context.Context, args map[string]any) (*toolapi.ToolResult, error) {
		name, _ := args["domain"].(string)
		switch {
		case strings.HasPrefix(name, wildcardProbePrefix):
			return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: ""}}}, nil
		case name == "bad.example.com":
			return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: "dig: timed out"}}, IsError: true}, nil
		case name == "gone.example.com":
			return nil, errors.New("sandbox unavailable")
		default:
			return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: ""}}}, nil // NXDOMAIN
		}
	})
	sw := NewSweeper(srv, nil, nil, nil, nil, nil, nil)
	res := SweepResult{}
	for _, s := range []string{"bad.example.com", "gone.example.com", "nx.example.com"} {
		res.noteSubdomain(s, "subfinder")
	}
	sw.resolveSubdomains(context.Background(), 1, sandbox.Scope{}, []string{"example.com"}, 0, &res)

	if res.StepErrors != 2 || res.SubdomainsResolved != 0 || res.StepsRun != 4 {
		t.Errorf("errors %d resolved %d steps %d; want 2, 0, 4", res.StepErrors, res.SubdomainsResolved, res.StepsRun)
	}
	if len(res.Steps) != 1 || !strings.Contains(res.Steps[0].Error, "2 of 4 lookups failed") {
		t.Errorf("summary step = %+v", res.Steps)
	}

	none := SweepResult{}
	sw.resolveSubdomains(context.Background(), 1, sandbox.Scope{}, []string{"example.com"}, 0, &none)
	if none.StepsRun != 0 || len(none.Steps) != 0 {
		t.Error("nothing to resolve must make no lookups")
	}
}
