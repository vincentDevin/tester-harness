package bounty

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"tester-harness/internal/sandbox"
)

const h1Header = "identifier,asset_type,instruction,eligible_for_bounty,eligible_for_submission,availability_requirement,confidentiality_requirement,integrity_requirement,max_severity,system_tags,created_at,updated_at\n"

// h1Export has the export's layout: multi-line quoted instructions, empty and
// not_defined requirements, out-of-scope rows closed to submission, and app
// identifiers that read like host names.
const h1Export = h1Header +
	"*.example.com,WILDCARD,\"Eligible for Tier B payouts. \n\nOnly for Example-owned assets. \",true,true,medium,high,high,critical,,2026-09-14 20:03:11 UTC,2026-09-21 14:07:31 UTC\n" +
	`api.example.com,URL,"",true,true,,,,critical,Example WAF,2026-09-14 18:10:43 UTC,2026-09-14 18:10:43 UTC
http://status.example.org,URL,"",false,true,,,,critical,,2026-03-25 16:12:33 UTC,2026-03-25 16:12:33 UTC
198.51.100.0/24,CIDR,"",true,true,,,,high,,2026-03-25 16:12:33 UTC,2026-03-25 16:12:33 UTC
https://git.example.net/example/core,SOURCE_CODE,"The repository.

==Partial scope only:==
the crates folder.",true,true,high,high,high,critical,,2026-02-26 18:31:10 UTC,2026-09-14 18:16:53 UTC
com.example.android,GOOGLE_PLAY_APP_ID,"Example Android App",true,true,,,,critical,,2026-09-14 18:10:43 UTC,2026-09-14 18:10:43 UTC
Example Desktop,DOWNLOADABLE_EXECUTABLES,"",false,true,,,,critical,,2026-03-25 16:12:33 UTC,2026-03-25 16:12:33 UTC
help.example.com,URL,"",false,false,not_defined,not_defined,not_defined,none,,2026-09-16 21:51:20 UTC,2026-09-16 21:51:20 UTC
auth.example.org,URL,"",false,false,,,,none,,2026-09-16 21:12:58 UTC,2026-09-16 21:12:58 UTC
`

func TestParseHackerOneCSV(t *testing.T) {
	p, err := ParseHackerOneCSV(strings.NewReader("\ufeff" + h1Export))
	if err != nil {
		t.Fatal(err)
	}
	if p.Name != "" || p.Platform != "hackerone" || len(p.InScope) != 7 || len(p.OutOfScope) != 2 {
		t.Fatalf("program = %+v", p)
	}
	wild, src, app := p.InScope[0], p.InScope[4], p.InScope[5]
	if wild.Type != AssetWildcard || wild.Value != "*.example.com" || !*wild.Eligible || wild.MaxSeverity != "critical" ||
		wild.Note != "Eligible for Tier B payouts. \n\nOnly for Example-owned assets." {
		t.Errorf("wildcard = %+v", wild)
	}
	if src.Type != AssetOther || !strings.HasPrefix(src.Note, "source code: The repository.") || !strings.Contains(src.Note, "crates folder") {
		t.Errorf("source code = %+v", src)
	}
	if app.Type != AssetOther || app.Value != "com.example.android" || app.Note != "google play app id: Example Android App" {
		t.Errorf("app = %+v", app)
	}
	if exe := p.InScope[6]; exe.Note != "downloadable executables" || *exe.Eligible {
		t.Errorf("executable = %+v", exe)
	}
	if out := p.OutOfScope[0]; out.Value != "help.example.com" || out.MaxSeverity != "none" || *out.Eligible {
		t.Errorf("out of scope = %+v", out)
	}

	m, err := Map(p)
	if err != nil {
		t.Fatal(err)
	}
	want := sandbox.TargetScope{
		CIDRs:     []string{"198.51.100.0/24"},
		Hostnames: []string{".example.com", "api.example.com", "status.example.org"},
		Deny:      &sandbox.Targets{Hostnames: []string{"auth.example.org", "help.example.com"}},
	}
	if !reflect.DeepEqual(m.Scope, want) || len(m.Unsupported) != 3 {
		t.Errorf("mapped = %+v", m)
	}
	gate := scopeGate(t, m.Scope)
	for target, allowed := range map[string]bool{
		"app.example.com": true, "https://api.example.com/v1": true, "198.51.100.9": true,
		"help.example.com": false, "https://help.example.com/": false, "example.com": false,
		"git.example.net": false, "com.example.android": false,
	} {
		if d := gate.Evaluate(sandbox.Request{Tool: "curl", Argv: []string{target}}); d.Allowed != allowed {
			t.Errorf("%s allowed = %v (%s), want %v", target, d.Allowed, d.Rule, allowed)
		}
	}
}

func TestParseHackerOneCSVRefuses(t *testing.T) {
	row := "a.example.com,URL,\"\",true,true,,,,critical,,2026-09-14 18:10:43 UTC,2026-09-14 18:10:43 UTC\n"
	for name, body := range map[string]string{
		"empty":                "",
		"another platform":     "Asset,Type,In scope\na.example.com,website,yes\n",
		"a column missing":     strings.Replace(h1Header, ",system_tags", "", 1) + row,
		"columns reordered":    strings.Replace(h1Header, "identifier,asset_type", "asset_type,identifier", 1) + row,
		"an unknown type":      h1Header + strings.Replace(row, ",URL,", ",MAINFRAME,", 1),
		"a lowercase type":     h1Header + strings.Replace(row, ",URL,", ",url,", 1),
		"a flag not a boolean": h1Header + strings.Replace(row, "true,true", "true,yes", 1),
		"a bounty flag":        h1Header + strings.Replace(row, "true,true", "1,true", 1),
		"a short row":          h1Header + "a.example.com,URL,\"\",true,true\n",
		"a broken quote":       h1Header + "a.example.com,URL,\"unclosed,true,true,,,,critical,,x,y\n",
		"no value":             h1Header + strings.Replace(row, "a.example.com", " ", 1),
		"nothing in scope":     h1Header + strings.Replace(row, "true,true", "false,false", 1),
	} {
		if _, err := ParseHackerOneCSV(strings.NewReader(body)); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: %v, want ErrFormat", name, err)
		}
	}
	_, err := ParseHackerOneCSV(strings.NewReader(h1Header + row + strings.Replace(row, ",URL,", ",MAINFRAME,", 1)))
	if err == nil || !strings.Contains(err.Error(), "line 3") || !strings.Contains(err.Error(), "MAINFRAME") {
		t.Errorf("an unknown type should name it and its line: %v", err)
	}
}

func TestImportHackerOneCSV(t *testing.T) {
	imp, scope, err := Import(FormatHackerOneCSV, strings.NewReader(h1Export))
	if err != nil || imp.Format != FormatHackerOneCSV || imp.ParserVersion != 1 || scope.Deny == nil {
		t.Errorf("import = %+v, %v", imp, err)
	}
	apps := h1Header + "com.example.android,GOOGLE_PLAY_APP_ID,\"\",true,true,,,,critical,,x,y\n"
	if _, _, err := Import(FormatHackerOneCSV, strings.NewReader(apps)); !errors.Is(err, ErrAllowsNothing) {
		t.Errorf("an app-only program: %v, want ErrAllowsNothing", err)
	}
}

func scopeGate(t *testing.T, s sandbox.TargetScope) sandbox.Scope {
	t.Helper()
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	ts, err := sandbox.ParseTargetScope(raw)
	if err != nil {
		t.Fatal(err)
	}
	return ts.Scope()
}
