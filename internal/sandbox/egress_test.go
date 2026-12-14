package sandbox

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"
)

func TestEgressPolicyFor(t *testing.T) {
	scope := Scope{
		CIDRs:     []string{"198.51.100.0/24", "203.0.113.7", "2001:db8::/32", "not-a-cidr"},
		Hostnames: []string{"*.Example.COM", "api.example.org.", "bad host", "x;rm -rf", "localhost"},
		URLGlobs:  []string{"https://shop.example.net:8443/*", "http://user@login.example.io/a"},
	}
	got := EgressPolicyFor(scope, "https://app.example.com/login", []string{"crt.sh", "evil.com,other.com", "a.com\nserver=/x/1.1.1.1"})
	want := EgressPolicy{
		CIDRs:         []string{"198.51.100.0/24", "203.0.113.7/32"},
		Hosts:         []string{"api.example.org", "app.example.com", "crt.sh", "example.com", "login.example.io", "shop.example.net"},
		OperatorHosts: []string{"crt.sh"}, PinnedIPs: []string{},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("EgressPolicyFor =\n %+v\nwant\n %+v", got, want)
	}
}

func TestEgressPolicyTargetForms(t *testing.T) {
	for target, want := range map[string]EgressPolicy{
		"198.51.100.10":     {CIDRs: []string{"198.51.100.10/32"}, Hosts: []string{}, OperatorHosts: []string{}, PinnedIPs: []string{}},
		"10.0.0.0/24":       {CIDRs: []string{"10.0.0.0/24"}, Hosts: []string{}, OperatorHosts: []string{}, PinnedIPs: []string{}},
		"app.example.com":   {CIDRs: []string{}, Hosts: []string{"app.example.com"}, OperatorHosts: []string{}, PinnedIPs: []string{}},
		"203.0.113.5:8080":  {CIDRs: []string{"203.0.113.5/32"}, Hosts: []string{}, OperatorHosts: []string{}, PinnedIPs: []string{}},
		"http://[::1]:8080": {CIDRs: []string{}, Hosts: []string{}, OperatorHosts: []string{}, PinnedIPs: []string{}},
	} {
		if got := EgressPolicyFor(Scope{}, target, nil); !reflect.DeepEqual(got, want) {
			t.Errorf("target %q: %+v, want %+v", target, got, want)
		}
	}
}

func TestEgressPolicyForIPv4Exclusions(t *testing.T) {
	const allowed = "198.51.100.0/24"
	scope := Scope{
		CIDRs: []string{allowed},
		Deny: &Targets{
			CIDRs:     []string{" 198.51.100.18/28 ", "2001:db8::/64", "::ffff:198.51.100.1/95", "invalid"},
			Hostnames: []string{"198.51.100.7:443", "excluded.example.test"},
			URLGlobs:  []string{"https://198.51.100.8/one-path/*"},
		},
	}
	scope = scope.UnderAuthorization(AuthorizationRef{ID: 1, Scope: &TargetScope{
		CIDRs: []string{allowed},
		Deny:  &Targets{CIDRs: []string{"198.51.100.7/32", "198.51.100.32"}},
	}})
	scope = scope.intersect(Scope{CIDRs: []string{allowed}, Deny: &Targets{CIDRs: []string{"198.51.100.6"}}})
	got := EgressPolicyFor(scope, "", nil)
	want := []string{"198.51.100.16/28", "198.51.100.32/32", "198.51.100.6/32", "198.51.100.7/32"}
	if !slices.Equal(got.CIDRs, []string{allowed}) || !slices.Equal(got.ExcludedCIDRs, want) {
		t.Fatalf("policy allows %v and excludes %v, want [%s] and %v", got.CIDRs, got.ExcludedCIDRs, allowed, want)
	}
	for _, tc := range []struct {
		ip      string
		allowed bool
	}{
		{"198.51.100.15", true},
		{"198.51.100.16", false},
		{"198.51.100.31", false},
		{"198.51.100.32", false},
		{"198.51.100.33", true},
		{"198.51.100.8", true},
	} {
		ip := netip.MustParseAddr(tc.ip)
		contains := func(cidr string) bool { return netip.MustParsePrefix(cidr).Contains(ip) }
		if matched := slices.ContainsFunc(got.CIDRs, contains) && !slices.ContainsFunc(got.ExcludedCIDRs, contains); matched != tc.allowed {
			t.Errorf("gateway policy allows %s = %t, want %t", ip, matched, tc.allowed)
		}
	}
}

func TestEgressPolicyPinsScopedDNSAndKeepsPassiveDNSSeparate(t *testing.T) {
	scope := Scope{Hostnames: []string{".example.test"}, DNSPins: []DNSPin{{
		Hostname: "api.example.test", IPs: []string{"203.0.113.8", "203.0.113.7"},
	}}}
	got := EgressPolicyFor(scope, "api.example.test", []string{"api.example.test", "feeds.example.net"})
	want := EgressPolicy{
		CIDRs:         []string{},
		Hosts:         []string{"api.example.test", "feeds.example.net"},
		OperatorHosts: []string{"feeds.example.net"},
		DNSPins:       []DNSPin{{Hostname: "api.example.test", IPs: []string{"203.0.113.7", "203.0.113.8"}}},
		PinnedIPs:     []string{"203.0.113.7", "203.0.113.8"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("EgressPolicyFor with pins =\n %+v\nwant\n %+v", got, want)
	}
	if got := formatDNSPins(got.DNSPins); got != "api.example.test=203.0.113.7,203.0.113.8" {
		t.Errorf("formatDNSPins = %q", got)
	}
}

func TestParseNftSetElems(t *testing.T) {
	raw := []byte(`{"nftables":[{"metainfo":{"version":"1.1.6"}},{"set":{"family":"inet","name":"denied4","elem":[{"elem":{"val":"8.8.4.4","timeout":7200,"expires":7190}},"169.254.169.254"]}}]}`)
	if got := parseNftSetElems(raw); !reflect.DeepEqual(got, []string{"8.8.4.4", "169.254.169.254"}) {
		t.Fatalf("parseNftSetElems = %v", got)
	}
	if got := parseNftSetElems([]byte("garbage")); got != nil {
		t.Fatalf("garbage should parse to nothing, got %v", got)
	}
}
