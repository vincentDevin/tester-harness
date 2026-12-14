package bounty

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"tester-harness/internal/sandbox"
)

const neutral = `{
  "format": "tester-harness-program", "version": 1,
  "program": {
    "name": "Example Corp", "platform": "example", "url": "https://bounty.example.org/example-corp",
    "in_scope": [
      {"type": "wildcard", "value": "*.example.com", "eligible_for_bounty": true, "max_severity": "critical"},
      {"type": "domain", "value": "Example.com"},
      {"type": "url", "value": "https://portal.example.org/api/", "and_below": true},
      {"type": "url", "value": "https://docs.example.org/guide"},
      {"type": "url", "value": "status.example.org"},
      {"type": "cidr", "value": "198.51.100.0/24"},
      {"type": "ip", "value": "203.0.113.7"},
      {"type": "ip", "value": "2001:db8::1"},
      {"type": "other", "value": "com.example.app", "note": "Android app"}
    ],
    "out_of_scope": [
      {"type": "domain", "value": "legacy.example.com"},
      {"type": "wildcard", "value": "*.staging.example.com"},
      {"type": "ip", "value": "198.51.100.99"},
      {"type": "other", "value": "github.com/example/infra"}
    ],
    "excluded_vulnerability_types": ["self-xss", "missing security headers"],
    "prohibited": ["dos", "social_engineering"],
    "rules": ["Use your own accounts."],
    "rubric": {"critical": "full compromise"}
  }
}`

func TestParseNeutral(t *testing.T) {
	p, err := ParseNeutral(strings.NewReader(neutral))
	if err != nil {
		t.Fatal(err)
	}
	if p.Name != "Example Corp" || len(p.InScope) != 9 || len(p.OutOfScope) != 4 || p.Rubric["critical"] != "full compromise" ||
		p.InScope[0].Eligible == nil || !*p.InScope[0].Eligible {
		t.Errorf("program = %+v", p)
	}
	for name, body := range map[string]string{
		"not JSON":           `nope`,
		"another format":     `{"format": "other", "version": 1, "program": {"name": "x", "in_scope": [{"type": "domain", "value": "a.example"}]}}`,
		"another version":    `{"format": "tester-harness-program", "version": 2, "program": {"name": "x", "in_scope": [{"type": "domain", "value": "a.example"}]}}`,
		"an unknown field":   `{"format": "tester-harness-program", "version": 1, "program": {"name": "x", "scope": []}}`,
		"no name":            `{"format": "tester-harness-program", "version": 1, "program": {"in_scope": [{"type": "domain", "value": "a.example"}]}}`,
		"nothing in scope":   `{"format": "tester-harness-program", "version": 1, "program": {"name": "x"}}`,
		"an unknown type":    `{"format": "tester-harness-program", "version": 1, "program": {"name": "x", "in_scope": [{"type": "app", "value": "x"}]}}`,
		"an empty value":     `{"format": "tester-harness-program", "version": 1, "program": {"name": "x", "in_scope": [{"type": "domain", "value": " "}]}}`,
		"a free prohibition": `{"format": "tester-harness-program", "version": 1, "program": {"name": "x", "in_scope": [{"type": "domain", "value": "a.example"}], "prohibited": ["being rude"]}}`,
		"trailing data":      neutral + `{}`,
	} {
		if _, err := ParseNeutral(strings.NewReader(body)); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: %v, want ErrFormat", name, err)
		}
	}
}

func TestMap(t *testing.T) {
	p, err := ParseNeutral(strings.NewReader(neutral))
	if err != nil {
		t.Fatal(err)
	}
	m, err := Map(p)
	if err != nil {
		t.Fatal(err)
	}
	want := sandbox.TargetScope{
		CIDRs:     []string{"198.51.100.0/24", "2001:db8::1/128", "203.0.113.7/32"},
		Hostnames: []string{".example.com", "example.com", "status.example.org"},
		URLGlobs:  []string{"https://docs.example.org/guide", "https://portal.example.org/api/*"},
		Deny:      &sandbox.Targets{CIDRs: []string{"198.51.100.99/32"}, Hostnames: []string{".staging.example.com", "legacy.example.com"}},
	}
	if !reflect.DeepEqual(m.Scope, want) {
		got, _ := json.Marshal(m.Scope)
		t.Errorf("scope = %s", got)
	}
	if len(m.Unsupported) != 2 || m.Unsupported[0].Asset.Value != "com.example.app" || !m.Unsupported[0].InScope ||
		m.Unsupported[1].Asset.Value != "github.com/example/infra" || m.Unsupported[1].InScope || m.Unsupported[0].Reason == "" {
		t.Errorf("unsupported = %+v", m.Unsupported)
	}

	// The gate enforces it: an excluded subdomain of an in-scope wildcard is
	// refused, deny before allow.
	raw, _ := json.Marshal(m.Scope)
	ts, err := sandbox.ParseTargetScope(raw)
	if err != nil {
		t.Fatal(err)
	}
	gate := ts.Scope()
	for target, allowed := range map[string]bool{
		"app.example.com": true, "example.com": true, "legacy.example.com": false, "a.staging.example.com": false,
		"198.51.100.7": true, "198.51.100.99": false, "203.0.113.7": true, "203.0.113.8": false, "other.example.net": false,
		"https://portal.example.org/api/v2/users": true, "https://portal.example.org/admin": false,
	} {
		d := gate.Evaluate(sandbox.Request{Tool: "curl", Argv: []string{target}})
		if d.Allowed != allowed {
			t.Errorf("%s allowed = %v (%s), want %v", target, d.Allowed, d.Rule, allowed)
		}
	}
}

func TestMapRefusals(t *testing.T) {
	onlyOther := Program{Name: "apps", InScope: []Asset{{Type: AssetOther, Value: "com.example.app"}}}
	m, err := Map(onlyOther)
	if !errors.Is(err, ErrAllowsNothing) || len(m.Unsupported) != 1 {
		t.Errorf("an all-other program = %+v, %v", m, err)
	}
	for _, a := range []Asset{
		{Type: AssetWildcard, Value: "api-*.example.com"},
		{Type: AssetWildcard, Value: "*.*.example.com"},
		{Type: AssetWildcard, Value: "example.com"},
		{Type: AssetDomain, Value: "localhost"},
		{Type: AssetDomain, Value: "bad host.example.com"},
		{Type: AssetCIDR, Value: "198.51.100.0/33"},
		{Type: AssetIP, Value: "198.51.100.300"},
		{Type: AssetURL, Value: "ftp://files.example.com/x"},
		{Type: AssetURL, Value: "https:///nohost"},
		{Type: AssetURL, Value: "https://bad_host/"},
	} {
		m, err := Map(Program{Name: "x", InScope: []Asset{{Type: AssetDomain, Value: "ok.example.com"}, a}})
		if err != nil || len(m.Unsupported) != 1 || m.Unsupported[0].Asset != a {
			t.Errorf("%s %q: %+v, %v; want it reported unsupported", a.Type, a.Value, m.Unsupported, err)
		}
	}
	if _, err := Map(Program{Name: "x", InScope: []Asset{{Type: AssetDomain, Value: "ok.example.com"}},
		OutOfScope: []Asset{{Type: AssetCIDR, Value: "198.51.100.0/24"}}}); err != nil {
		t.Errorf("an out-of-scope network: %v", err)
	}
}

func TestCovering(t *testing.T) {
	p := Program{
		InScope: []Asset{
			{Type: AssetWildcard, Value: "*.example.com"},
			{Type: AssetDomain, Value: "api.example.com"},
			{Type: AssetURL, Value: "https://portal.example.org/api/", AndBelow: true},
			{Type: AssetCIDR, Value: "198.51.100.0/24"},
			{Type: AssetIP, Value: "198.51.100.7"},
			{Type: AssetOther, Value: "com.example.app"},
		},
		OutOfScope: []Asset{{Type: AssetDomain, Value: "help.example.com"}},
	}
	for _, c := range []struct{ target, in, out string }{
		{"api.example.com", "api.example.com", ""},
		{"https://api.example.com/upload", "api.example.com", ""},
		{"shop.example.com:443", "*.example.com", ""},
		{"help.example.com", "*.example.com", "help.example.com"},
		{"https://portal.example.org/api/v2/users", "https://portal.example.org/api/", ""},
		{"198.51.100.7", "198.51.100.7", ""},
		{"198.51.100.9", "198.51.100.0/24", ""},
		{"elsewhere.example.net", "", ""},
		{"com.example.app", "", ""},
		{"the login form", "", ""},
	} {
		in, out := p.Covering(c.target)
		if value(in) != c.in || value(out) != c.out {
			t.Errorf("Covering(%q) = (%q, %q), want (%q, %q)", c.target, value(in), value(out), c.in, c.out)
		}
	}
}

func value(a *Asset) string {
	if a == nil {
		return ""
	}
	return a.Value
}
