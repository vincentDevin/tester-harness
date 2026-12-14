package sandbox

import (
	"strings"
	"testing"
)

func TestRegistrableDomainAndPublicSuffix(t *testing.T) {
	cases := []struct {
		host   string
		reg    string
		isSuff bool
	}{
		{"App.Example.COM:8443", "example.com", false},
		{"app.example.com.", "example.com", false},
		{"tenant-a.github.io", "tenant-a.github.io", false},
		{"github.io", "", true},
		{"GITHUB.IO", "", true},
		{"co.uk", "", true},
		{"shop.example.co.uk", "example.co.uk", false},
		{"bucket.s3.amazonaws.com", "bucket.s3.amazonaws.com", false},
		{"s3.amazonaws.com", "", true},
		{"com", "", true},
		{"198.51.100.7", "", false},
		{"[2001:db8::1]:443", "", false},
		{"", "", false},
	}
	for _, tc := range cases {
		if got := RegistrableDomain(tc.host); got != tc.reg {
			t.Errorf("RegistrableDomain(%q) = %q, want %q", tc.host, got, tc.reg)
		}
		if got := IsPublicSuffix(tc.host); got != tc.isSuff {
			t.Errorf("IsPublicSuffix(%q) = %v, want %v", tc.host, got, tc.isSuff)
		}
	}
}

func TestValidateScopeEntriesTable(t *testing.T) {
	for _, tc := range []struct {
		name  string
		hosts []string
		globs []string
		want  string
	}{
		{"ordinary suffix", []string{".example.com"}, nil, ""},
		{"suffix below public suffix", []string{".foo.github.io"}, nil, ""},
		{"exact public suffix host", []string{"github.io"}, nil, ""},
		{"ip suffix", []string{".198.51.100.7"}, nil, ""},
		{"public suffix .com", []string{".com"}, nil, "public suffix"},
		{"public suffix .co.uk", []string{".co.uk"}, nil, "public suffix"},
		{"private suffix .github.io", []string{".GITHUB.IO"}, nil, "public suffix"},
		{"private suffix .s3.amazonaws.com", []string{".s3.amazonaws.com"}, nil, "public suffix"},
		{"suffix with port", []string{".co.uk:443"}, nil, "public suffix"},
		{"safe URL glob", nil, []string{"https://*.example.com/*"}, ""},
		{"safe private subdomain glob", nil, []string{"https://*.foo.github.io/*"}, ""},
		{"path wildcard only", nil, []string{"https://app.example.com/api/*"}, ""},
		{"host wildcard over public suffix", nil, []string{"https://*.com/*"}, "public suffix"},
		{"host wildcard over co.uk", nil, []string{"https://*.co.uk/*"}, "public suffix"},
		{"host wildcard over github.io", nil, []string{"https://*.github.io/*"}, "public suffix"},
		{"host wildcard over s3", nil, []string{"https://*.s3.amazonaws.com/*"}, "public suffix"},
		{"bare wildcard host", nil, []string{"https://*/*"}, "public suffix"},
		{"open host prefix", nil, []string{"https://app.example.com*"}, "public suffix"},
		{"userinfo and port", nil, []string{"https://user@*.example.com:8443/x"}, ""},
	} {
		err := ValidateScopeEntries(tc.hosts, tc.globs)
		if tc.want == "" && err != nil {
			t.Errorf("%s: unexpected error %v", tc.name, err)
		}
		if tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: error = %v, want %q", tc.name, err, tc.want)
		}
	}
}

func TestParseTargetScopeRejectsPublicSuffixWildcards(t *testing.T) {
	for _, raw := range []string{
		`{"hostnames":[".com"]}`,
		`{"hostnames":[".co.uk"]}`,
		`{"hostnames":[".github.io"]}`,
		`{"hostnames":["app.example.com"],"deny":{"hostnames":[".co.uk"]}}`,
		`{"url_globs":["https://*.co.uk/*"]}`,
		`{"url_globs":["https://*.github.io/*"]}`,
		`{"hostnames":["app.example.com"],"url_globs":["https://*.github.io/*"]}`,
		`{"hostnames":["app.example.com"],"deny":{"url_globs":["https://*.github.io/*"]}}`,
	} {
		if _, err := ParseTargetScope([]byte(raw)); err == nil || !strings.Contains(err.Error(), "public suffix") && !strings.Contains(err.Error(), "wildcard") {
			t.Errorf("%s: err = %v, want public-suffix wildcard refusal", raw, err)
		}
	}
	for _, raw := range []string{
		`{"hostnames":[".example.com"]}`,
		`{"hostnames":[".tenant-a.github.io"]}`,
		`{"url_globs":["https://*.example.com/api/*"]}`,
		`{"hostnames":["app.example.com"],"url_globs":["https://*.foo.github.io/*"]}`,
	} {
		if _, err := ParseTargetScope([]byte(raw)); err != nil {
			t.Errorf("%s: valid scope refused: %v", raw, err)
		}
	}
}

func TestScopeEvaluateJudgesRegistrableDomainBoundaries(t *testing.T) {
	shared := Scope{Hostnames: []string{".tenant-a.github.io", "tenant-b.github.io"}}
	for target, want := range map[string]bool{
		"https://api.tenant-a.github.io/": true,
		"https://tenant-a.github.io/":     false, // suffix requires a subdomain
		"https://tenant-b.github.io/":     true,
		"https://tenant-c.github.io/":     false,
		"https://gitlab.example.com/":     false,
	} {
		if got := shared.Evaluate(Request{Argv: []string{target}}).Allowed; got != want {
			t.Errorf("shared scope %q allowed=%v, want %v", target, got, want)
		}
	}
	normal := Scope{Hostnames: []string{".example.com"}}
	if !normal.Evaluate(Request{Argv: []string{"https://api.example.com/x"}}).Allowed {
		t.Error("ordinary suffix rejected its subdomain")
	}
	if normal.Evaluate(Request{Argv: []string{"https://badexample.com/"}}).Allowed {
		t.Error("ordinary suffix matched a lookalike suffix")
	}
	if normal.Evaluate(Request{Argv: []string{"https://example.com.evil.test/"}}).Allowed {
		t.Error("ordinary suffix matched a longer domain")
	}
	globs := Scope{URLGlobs: []string{"https://*.example.com/api/*"}}
	if !globs.Evaluate(Request{Argv: []string{"https://api.example.com/api/x"}}).Allowed {
		t.Error("valid URL glob rejected its target")
	}
	if globs.Evaluate(Request{Argv: []string{"https://api.example.com.evil.test/api/x"}}).Allowed {
		t.Error("URL glob matched another domain")
	}
	// A stored old-style invalid scope fails closed at evaluation.
	for name, s := range map[string]Scope{
		"host suffix": {Hostnames: []string{".github.io"}},
		"url glob":    {URLGlobs: []string{"https://*.github.io/*"}},
		"deny suffix": {Hostnames: []string{"app.example.com"}, Deny: &Targets{Hostnames: []string{".co.uk"}}},
	} {
		d := s.Evaluate(Request{Argv: []string{"https://x.tenant.github.io/"}})
		if d.Allowed || d.Rule != RuleOutOfScope || !strings.Contains(d.Reason, "public suffix") {
			t.Errorf("%s: evaluation = %+v, want misconfigured public-suffix refusal", name, d)
		}
	}
	if err := (Scope{Hostnames: []string{"app.example.com"}, Deny: &Targets{Hostnames: []string{".github.io"}}}).ValidateBoundaries(); err == nil {
		t.Error("invalid deny boundary accepted")
	}
}

func TestURLGlobWildcardBaseEdges(t *testing.T) {
	for glob, want := range map[string]struct {
		base string
		wild bool
	}{
		"example.com/*":                 {"", false},
		"https://*.example.com/*":       {"example.com", true},
		"https://[2001:db8::1]/*":       {"", false},
		"https://:443/*":                {"", false},
		"https://*.:443/*":              {"", true},
		"https://*.example.com.:8443/x": {"example.com", true},
		"https://user@*.example.com/x":  {"example.com", true},
		"https://app.example.com/api/*": {"", false},
	} {
		gotBase, gotWild := urlGlobWildcardBase(glob)
		if gotBase != want.base || gotWild != want.wild {
			t.Errorf("urlGlobWildcardBase(%q) = %q,%v want %q,%v", glob, gotBase, gotWild, want.base, want.wild)
		}
	}
	if suffixWithinRegistrable("*.example.com", "a.example.com") {
		t.Error("wildcard base accepted")
	}
	if suffixWithinRegistrable("github.io", "tenant.github.io") {
		t.Error("public-suffix base accepted")
	}
	if urlMatches("https://x.tenant.github.io/", []string{"https://*.github.io/*"}) {
		t.Error("invalid stored public-suffix glob matched")
	}
}
