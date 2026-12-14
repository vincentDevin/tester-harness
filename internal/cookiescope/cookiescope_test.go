package cookiescope

import (
	"encoding/json"
	"strings"
	"testing"

	"tester-harness/internal/sandbox"
)

func TestAnalyzeCookieScopeTable(t *testing.T) {
	shared := sandbox.Scope{Hostnames: []string{".tenant-a.github.io"}}
	example := sandbox.Scope{Hostnames: []string{".example.com"}}
	exact := sandbox.Scope{Hostnames: []string{"app.example.com"}}
	suffixed := sandbox.Scope{Hostnames: []string{".app.example.com"}}
	glob := sandbox.Scope{URLGlobs: []string{"https://*.example.com/*"}}

	cases := []struct {
		name    string
		host    string
		scope   sandbox.Scope
		cookies []string
		rule    string
	}{
		{"no domain attribute", "app.example.com", example, []string{"sid=secret123; Path=/; HttpOnly; Secure"}, ""},
		{"safe registrable domain", "app.example.com", example, []string{"sid=1; Domain=example.com"}, ""},
		{"safe narrower domain", "api.app.example.com", suffixed, []string{"sid=1; Domain=app.example.com"}, ""},
		{"case and leading dot normalized", "APP.Example.COM:8443", example, []string{"sid=1; domain=.EXAMPLE.com."}, ""},
		{"safe quoted domain", "app.example.com", example, []string{`sid=1; Domain=".Example.com"`}, ""},
		{"safe URL glob scope", "api.example.com", glob, []string{"sid=1; Domain=example.com"}, ""},
		{"empty scope falls back to host eTLD+1", "app.example.com", sandbox.Scope{}, []string{"sid=1; Domain=example.com"}, ""},
		{"ip host no domain", "198.51.100.7", sandbox.Scope{CIDRs: []string{"198.51.100.0/24"}}, []string{"sid=1; Path=/"}, ""},
		{"public suffix com", "app.example.com", example, []string{"sid=1; Domain=com"}, RulePublicSuffixDomain},
		{"public suffix co.uk", "shop.example.co.uk", sandbox.Scope{Hostnames: []string{".example.co.uk"}}, []string{"sid=1; Domain=.co.uk"}, RulePublicSuffixDomain},
		{"private suffix github.io", "app.tenant-a.github.io", shared, []string{"sid=1; Domain=github.io"}, RulePublicSuffixDomain},
		{"private suffix s3", "bucket.s3.amazonaws.com", sandbox.Scope{Hostnames: []string{"bucket.s3.amazonaws.com"}}, []string{"sid=1; Domain=s3.amazonaws.com"}, RulePublicSuffixDomain},
		{"domain mismatch", "app.example.com", example, []string{"sid=1; Domain=other.example.com"}, RuleDomainMismatch},
		{"lookalike suffix mismatch", "app.example.com", example, []string{"sid=1; Domain=badexample.com"}, RuleDomainMismatch},
		{"ip host with domain attribute", "198.51.100.7", sandbox.Scope{CIDRs: []string{"198.51.100.0/24"}}, []string{"sid=1; Domain=example.com"}, RuleDomainMismatch},
		{"empty domain attribute", "app.example.com", example, []string{"sid=1; Domain="}, RuleDomainMismatch},
		{"domain without equals", "app.example.com", example, []string{"sid=1; Domain"}, RuleDomainMismatch},
		{"wider than exact in-scope host", "app.example.com", exact, []string{"sid=1; Domain=example.com"}, RuleWiderThanScope},
		{"wider than suffixed in-scope host", "x.app.example.com", suffixed, []string{"sid=1; Domain=example.com"}, RuleWiderThanScope},
		{"multiple domain attributes both flagged", "app.example.com", exact, []string{"sid=1; Domain=com; Domain=example.com"}, RulePublicSuffixDomain},
		{"empty cookie name", "app.example.com", example, []string{"=value; Domain=co.uk; Path=/"}, RulePublicSuffixDomain},
		{"empty attributes ignored", "app.example.com", example, []string{"sid=1; ; Domain=example.com; ;"}, ""},
	}
	for _, tc := range cases {
		got := Analyze(tc.host, tc.cookies, tc.scope)
		if tc.rule == "" {
			if got.Flagged != 0 {
				t.Errorf("%s: flagged %+v, want none", tc.name, got.Findings)
			}
			continue
		}
		if got.Flagged == 0 || len(got.Findings) == 0 || got.Findings[0].Rule != tc.rule {
			t.Errorf("%s: findings = %+v, want rule %q", tc.name, got.Findings, tc.rule)
			continue
		}
		if got.Findings[0].Reason == "" {
			t.Errorf("%s: finding has no reason", tc.name)
		}
	}
	// Multiple Domain attributes yield a finding for each suspicious one.
	got := Analyze("app.example.com", []string{"sid=1; Domain=com; Domain=other.example.com"}, exact)
	if got.Flagged != 2 || got.Findings[0].Rule != RulePublicSuffixDomain || got.Findings[1].Rule != RuleDomainMismatch {
		t.Errorf("two domain attributes = %+v", got.Findings)
	}
}

func TestAnalyzeReportsScopeDomainsAndNeverValues(t *testing.T) {
	scope := sandbox.Scope{
		Hostnames: []string{".Example.COM:8443", "app.partner.test"},
		URLGlobs:  []string{"https://*.tenant-a.github.io/*"},
	}
	secret := "session-value-do-not-echo"
	got := Analyze("API.example.com", []string{"sid=" + secret + "; Domain=co.uk"}, scope)
	if got.Host != "api.example.com" || got.Checked != 1 || got.Flagged != 1 {
		t.Errorf("analysis = %+v", got)
	}
	if strings.Join(got.InScopeDomains, ",") != "example.com,app.partner.test,tenant-a.github.io" {
		t.Errorf("in-scope domains = %v", got.InScopeDomains)
	}
	if strings.Join(got.InScopeRegistrableDomains, ",") != "example.com,partner.test,tenant-a.github.io" {
		t.Errorf("registrable domains = %v", got.InScopeRegistrableDomains)
	}
	raw, _ := json.Marshal(got)
	if strings.Contains(string(raw), secret) {
		t.Errorf("analysis leaked the cookie value: %s", raw)
	}
	if got.Findings[0].Cookie != "sid" || got.Findings[0].Domain != "co.uk" {
		t.Errorf("finding = %+v", got.Findings[0])
	}
	empty := Analyze("app.example.com", nil, sandbox.Scope{})
	if empty.Checked != 0 || empty.Flagged != 0 || empty.InScopeDomains == nil || empty.InScopeRegistrableDomains == nil || empty.Findings == nil {
		t.Errorf("empty analysis = %+v", empty)
	}
}

func TestCPUBranchCoverageHelpers(t *testing.T) {
	if n, d := parseSetCookie("a=b=c; Path=/; DOMAIN=.Example.com"); n != "a" || len(d) != 1 || d[0] != ".Example.com" {
		t.Errorf("parseSetCookie = %q %v", n, d)
	}
	if normalizeCookieDomain(` ".Example.COM." `) != "example.com" {
		t.Errorf("normalizeCookieDomain = %q", normalizeCookieDomain(` ".Example.COM." `))
	}
	if normalizeHost(" [2001:db8::1]:443 ") != "2001:db8::1" {
		t.Errorf("normalizeHost = %q", normalizeHost(" [2001:db8::1]:443 "))
	}
	// Empty allowed list with an IP host: browser domain rules already flagged
	// above; the helper stays permissive for non-IP fallback only.
	if !domainWithinAllowed("example.com", nil, "198.51.100.7") {
		t.Error("IP fallback should not pretend to know a registrable domain")
	}
	if !domainWithinAllowed("sub.example.com", nil, "app.example.com") ||
		domainWithinAllowed("other.com", nil, "app.example.com") {
		t.Error("fallback host registrable domain rules are wrong")
	}
}
