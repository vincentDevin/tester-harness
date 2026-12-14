package bounty

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestImportBurpSuite(t *testing.T) {
	f, err := os.Open("testdata/burp-scope.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	imp, scope, err := Import(FormatBurpSuite, f)
	if err != nil {
		t.Fatal(err)
	}
	if imp.Format != FormatBurpSuite || imp.ParserVersion != 1 || imp.Name != "" || imp.Platform != "" {
		t.Errorf("import = %+v", imp)
	}

	// The http and https rules for a host are one asset; a disabled rule is
	// skipped; an excluded host is denied inside the included wildcard. The
	// scope carries hosts and addresses only: importing grants no DNS pins.
	raw, err := json.Marshal(scope)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"cidrs":["192.0.2.10/32"],"hostnames":[".example.com",".example.org","app.example.com","example.org"],` +
		`"deny":{"hostnames":["help.example.com"]}}`
	if string(raw) != want {
		t.Errorf("scope = %s\nwant    %s", raw, want)
	}
	if got := assetList(imp.InScope); got != "domain app.example.com, wildcard *.example.com, domain example.org, "+
		"wildcard *.example.org, ip 192.0.2.10, other, other" {
		t.Errorf("in scope = %s", got)
	}
	if imp.InScope[0].Note != `Burp host ^app\.example\.com$` {
		t.Errorf("note = %q, want the rule's host regex", imp.InScope[0].Note)
	}

	var unsupported []string
	for _, u := range imp.Unsupported {
		unsupported = append(unsupported, fmt.Sprintf("%t %s: %s", u.InScope, u.Asset.Value, u.Asset.Note))
	}
	wantUnsupported := []string{
		`true host=^(api|www)\.example\.net$ protocol=https port=^443$ file=^/.*: the host regex is not a literal host, its "^.*\." wildcard, or "^(.*\.)?" for both`,
		`true host=^staging\.example\.net$ protocol=https port=^8443$: a port rule other than 80 or 443: the gate scopes hosts, not ports`,
		`false host=^app\.example\.com$ protocol=https port=^443$ file=^/logout.*: a path rule: only every path (^/.*) is read`,
	}
	if !slices.Equal(unsupported, wantUnsupported) {
		t.Errorf("unsupported =\n%s\nwant\n%s", strings.Join(unsupported, "\n"), strings.Join(wantUnsupported, "\n"))
	}

	in, out := imp.Covering("https://help.example.com/")
	if in == nil || in.Value != "*.example.com" || out == nil || out.Value != "help.example.com" {
		t.Errorf("Covering(help) = %+v, %+v; want the wildcard, excluded by the host", in, out)
	}
}

// A platform's Burp export of a program enforces the same scope as its CSV
// export: one rule per web asset and protocol, the non-web assets left out.
func TestBurpSuiteMatchesHackerOneCSV(t *testing.T) {
	read := func(format, path string) (Imported, string) {
		t.Helper()
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		imp, scope, err := Import(format, f)
		if err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		raw, err := json.Marshal(scope)
		if err != nil {
			t.Fatal(err)
		}
		return imp, string(raw)
	}
	burp, burpScope := read(FormatBurpSuite, "testdata/hackerone-burp.json")
	csv, csvScope := read(FormatHackerOneCSV, "testdata/hackerone-scope.csv")
	want := `{"hostnames":[".example.com","api.example.net","example.org"],"deny":{"hostnames":["help.example.com"]}}`
	if burpScope != want || csvScope != want {
		t.Errorf("scope from burp = %s, from csv = %s, want both %s", burpScope, csvScope, want)
	}
	if len(burp.Unsupported) != 0 || len(csv.Unsupported) != 2 {
		t.Errorf("unsupported: burp %+v, csv %+v; want none, and the csv's repository and app", burp.Unsupported, csv.Unsupported)
	}
}

func TestFormatNames(t *testing.T) {
	if got := FormatNames(); !slices.Equal(got, []string{FormatBurpSuite, FormatHackerOneCSV, FormatNeutral}) {
		t.Errorf("FormatNames() = %v", got)
	}
}

func TestBurpHostForms(t *testing.T) {
	for host, want := range map[string]string{
		`^app\.example\.com$`:      "domain app.example.com",
		`^APP\.Example\.COM$`:      "domain app.example.com",
		" ^app\\.example\\.com$ ":  "domain app.example.com", //nolint:gocritic // padded input under test
		`^.*\.example\.com$`:       "wildcard *.example.com",
		`^.+\.example\.com$`:       "wildcard *.example.com",
		`^(.*\.)?example\.com$`:    "domain example.com, wildcard *.example.com",
		`^(.+\.)?example\.com$`:    "domain example.com, wildcard *.example.com",
		`^192\.0\.2\.10$`:          "ip 192.0.2.10",
		`^xn--bcher-kva\.example$`: "domain xn--bcher-kva.example",

		`^.*\.192\.0\.2\.10$`:       "other", // a wildcard over an address
		`^.*\.0\.2\.10$`:            "other", // a numeric name, not an address
		`^app\.example\.com`:        "other", // unanchored
		`app\.example\.com$`:        "other",
		`^app.example.com$`:         "other", // "." matches any character
		`^(api|www)\.example\.com$`: "other",
		`^[a-z]+\.example\.com$`:    "other",
		`^my\-app\.example\.com$`:   "other",
		`^app\.\.example\.com$`:     "other",
		`^.*example\.com$`:          "other",
		`^localhost$`:               "other",
		`^.*$`:                      "other",
		`^$`:                        "other",
		`^`:                         "other",
		``:                          "other",
	} {
		got := assetList(burpRuleAssets(burpRule{Enabled: true, Host: host}))
		if got != want {
			t.Errorf("host %q = %s, want %s", host, got, want)
		}
	}
}

func TestBurpRuleRestrictions(t *testing.T) {
	const host = `^app\.example\.com$`
	for name, tc := range map[string]struct {
		rule burpRule
		why  string
	}{
		"https on 443, every path": {burpRule{Protocol: "https", Port: "^443$", File: "^/.*"}, ""},
		"any protocol, web ports":  {burpRule{Protocol: "ANY", Port: "^(80|443)$", File: ".*"}, ""},
		"ftp":                      {burpRule{Protocol: "ftp"}, `protocol "ftp" is not any, http or https`},
		"another port":             {burpRule{Protocol: "https", Port: "^(443|8443)$"}, "a port rule other than 80 or 443"},
		"a path":                   {burpRule{File: "^/api/.*"}, "a path rule"},
	} {
		tc.rule.Host = host
		got := burpRuleAssets(tc.rule)
		switch {
		case tc.why == "" && assetList(got) != "domain app.example.com":
			t.Errorf("%s: %+v, want the host", name, got)
		case tc.why != "" && (len(got) != 1 || got[0].Type != AssetOther || !strings.HasPrefix(got[0].Note, tc.why)):
			t.Errorf("%s: %+v, want an other asset noting %q", name, got, tc.why)
		}
	}
	if got := describeBurp(burpRule{Host: host, File: "^/api/.*"}); got != `host=^app\.example\.com$ file=^/api/.*` {
		t.Errorf("describeBurp = %q", got)
	}
}

func TestParseBurpSuiteRefuses(t *testing.T) {
	rule := `{"enabled": true, "host": "^app\\.example\\.com$"}`
	for name, tc := range map[string]struct{ doc, want string }{
		"not JSON":       {`target: scope`, "not a Burp Suite scope"},
		"trailing data":  {`{"target": {"scope": {"include": [` + rule + `]}}} {}`, "trailing data"},
		"no scope":       {`{"proxy": {"intercept": true}}`, "it has no target.scope"},
		"simple mode":    {`{"target": {"scope": {"advanced_mode": false, "include": [{"enabled": true, "prefix": "https://app.example.com/"}]}}}`, "simple scope mode"},
		"unknown field":  {`{"target": {"scope": {"include": [{"enabled": true, "host": "^a\\.example\\.com$", "include_subdomains": true}]}}}`, `unknown field "include_subdomains"`},
		"not a list":     {`{"target": {"scope": {"include": ` + rule + `}}}`, "target.scope"},
		"scope a string": {`{"target": {"scope": "app.example.com"}}`, "target.scope"},
		"all disabled":   {`{"target": {"scope": {"include": [{"enabled": false, "host": "^app\\.example\\.com$"}]}}}`, "nothing in scope"},
		"only excludes":  {`{"target": {"scope": {"exclude": [` + rule + `]}}}`, "nothing in scope"},
	} {
		_, err := ParseBurpSuite(strings.NewReader(tc.doc))
		if !errors.Is(err, ErrFormat) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want ErrFormat saying %q", name, err, tc.want)
		}
	}

	// A file the gate can enforce none of is read, then refused by Map.
	none := `{"target": {"scope": {"advanced_mode": true, "include": [{"enabled": true, "host": "^.*$"}]}}}`
	imp, _, err := Import(FormatBurpSuite, strings.NewReader(none))
	if !errors.Is(err, ErrAllowsNothing) || len(imp.Unsupported) != 1 || !imp.Unsupported[0].InScope {
		t.Errorf("an all-unsupported scope = %+v, %v; want what was read, and ErrAllowsNothing", imp, err)
	}
}

// assetList writes assets as "type value", an other asset as its type.
func assetList(assets []Asset) string {
	var parts []string
	for _, a := range assets {
		if a.Type == AssetOther {
			parts = append(parts, a.Type)
		} else {
			parts = append(parts, a.Type+" "+a.Value)
		}
	}
	return strings.Join(parts, ", ")
}
