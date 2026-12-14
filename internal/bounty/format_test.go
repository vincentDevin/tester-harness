package bounty

import (
	"errors"
	"strings"
	"testing"
)

func TestImport(t *testing.T) {
	imp, scope, err := Import(FormatNeutral, strings.NewReader(neutral))
	if err != nil {
		t.Fatal(err)
	}
	if imp.Name != "Example Corp" || imp.Format != FormatNeutral || imp.ParserVersion != 1 ||
		len(imp.Unsupported) != 2 || len(scope.Hostnames) != 3 || scope.Deny == nil {
		t.Errorf("import = %+v, scope %+v", imp, scope)
	}

	if _, _, err := Import("spreadsheet", strings.NewReader(neutral)); !errors.Is(err, ErrUnknownFormat) ||
		!strings.Contains(err.Error(), FormatNeutral) {
		t.Errorf("unknown format: %v", err)
	}
	if _, _, err := Import(FormatNeutral, strings.NewReader(`{}`)); !errors.Is(err, ErrFormat) {
		t.Errorf("a bad file: %v", err)
	}
	apps := `{"format": "tester-harness-program", "version": 1, "program": {"name": "apps",
		"in_scope": [{"type": "other", "value": "com.example.app"}]}}`
	imp, _, err = Import(FormatNeutral, strings.NewReader(apps))
	if !errors.Is(err, ErrAllowsNothing) || imp.Name != "apps" || len(imp.Unsupported) != 1 {
		t.Errorf("an all-other program = %+v, %v; want what was read, and ErrAllowsNothing", imp, err)
	}
}

func TestExcludes(t *testing.T) {
	p := Program{ExcludedVulnTypes: []string{"Self-XSS", "missing security headers"}}
	for vulnType, want := range map[string]string{
		"self-xss":                  "Self-XSS",
		"SELF_XSS":                  "Self-XSS",
		"Missing  Security-Headers": "missing security headers",
		"xss":                       "",
		"":                          "",
		" - ":                       "",
	} {
		if got := p.Excludes(vulnType); got != want {
			t.Errorf("Excludes(%q) = %q, want %q", vulnType, got, want)
		}
	}
}
