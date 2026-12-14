package sandbox

import (
	"strings"
	"testing"
)

func TestScopeEntriesIgnoreWhitespace(t *testing.T) {
	s := Scope{CIDRs: []string{" 192.0.2.0/24 ", "", "  "}, Hostnames: []string{" app.example.com "}}
	for _, target := range []string{"192.0.2.10", "app.example.com", "https://app.example.com/login"} {
		if err := s.Allow([]string{target}); err != nil {
			t.Errorf("Allow(%s) = %v; a padded entry made the scope misconfigured", target, err)
		}
	}
	if err := s.Allow([]string{"198.51.100.1"}); err == nil {
		t.Error("an address outside the padded CIDR was allowed")
	}
	if err := (Scope{CIDRs: []string{"not-a-cidr"}}).Allow([]string{"192.0.2.1"}); err == nil || !strings.Contains(err.Error(), "misconfigured") {
		t.Errorf("a malformed CIDR must still fail closed: %v", err)
	}

	deny := Scope{Deny: &Targets{CIDRs: []string{" 192.0.2.128/25 "}, Hostnames: []string{" admin.example.com:8443 "}}}
	if d := deny.matchDeny(*deny.Deny, []string{"192.0.2.200"}); d.Rule != RuleDenyTarget || strings.Contains(d.Reason, "malformed") {
		t.Errorf("a padded deny CIDR did not deny cleanly: %+v", d)
	}
	if d := deny.matchDeny(*deny.Deny, []string{"https://admin.example.com/"}); d.Rule != RuleDenyTarget {
		t.Errorf("a host:port deny entry did not deny its host: %+v", d)
	}
	if d := deny.matchDeny(*deny.Deny, []string{"192.0.2.10"}); d.Rule != "" {
		t.Errorf("an address outside the deny list was denied: %+v", d)
	}
}

func TestHostPortEntryNamesItsHost(t *testing.T) {
	s := Scope{Hostnames: []string{"app.example.com:8443", "[2001:db8::5]:443", "192.0.2.7:8080"}}
	for _, target := range []string{"app.example.com", "app.example.com:8443", "http://app.example.com:8080/", "2001:db8::5", "192.0.2.7"} {
		if err := s.Allow([]string{target}); err != nil {
			t.Errorf("Allow(%s) = %v", target, err)
		}
	}
	if err := s.Allow([]string{"other.example.com"}); err == nil {
		t.Error("another host was allowed")
	}
}

func TestAllowsNetwork(t *testing.T) {
	s := Scope{CIDRs: []string{"192.0.2.0/24", " 2001:db8::/32 ", "198.51.100.7"}}
	cases := map[string]bool{
		"192.0.2.0/24":      true,
		"192.0.2.128/25":    true,
		"192.0.2.200/32":    true,
		" 192.0.2.0/26 ":    true, //nolint:gocritic // padded input under test
		"192.0.0.0/16":      false,
		"203.0.113.0/24":    false,
		"2001:db8:1::/48":   true,
		"2001:db9::/32":     false,
		"198.51.100.7/32":   true,
		"198.51.100.0/24":   false,
		"192.0.2.0/24-junk": false,
		"192.0.2.10":        false,
	}
	for cidr, want := range cases {
		if got := s.AllowsNetwork(cidr); got != want {
			t.Errorf("AllowsNetwork(%q) = %v, want %v", cidr, got, want)
		}
	}
	if (Scope{CIDRs: []string{"bad"}}).AllowsNetwork("192.0.2.0/24") {
		t.Error("a malformed scope allowed a network")
	}
	if (Scope{}).AllowsNetwork("192.0.2.0/24") {
		t.Error("an empty CIDR list allowed a network")
	}
}
