package assets

import (
	"testing"

	"tester-harness/internal/sandbox"
)

func class(c Criticality, m sandbox.Targets) Class { return Class{Match: m, Criticality: c} }

func TestResolveMostSpecificWins(t *testing.T) {
	t.Parallel()
	classes := []Class{
		class(Low, sandbox.Targets{CIDRs: []string{"10.0.0.0/8"}}),
		class(Normal, sandbox.Targets{CIDRs: []string{"10.1.0.0/16"}}),
		class(High, sandbox.Targets{Hostnames: []string{".example.com"}}),
		class(Normal, sandbox.Targets{Hostnames: []string{".corp.example.com"}}),
		class(CrownJewel, sandbox.Targets{Hostnames: []string{"db.corp.example.com", "10.1.2.3"}}),
		class(High, sandbox.Targets{URLGlobs: []string{"https://app.example.com/*"}}),
		class(CrownJewel, sandbox.Targets{URLGlobs: []string{"https://app.example.com/billing/*"}}),
	}
	for target, want := range map[string]string{
		"10.9.9.9":                              "cidr 10.0.0.0/8",
		"10.1.9.9:22":                           "cidr 10.1.0.0/16",
		"10.1.2.3":                              "hostname 10.1.2.3",
		"web.example.com":                       "hostname .example.com",
		"web.corp.example.com":                  "hostname .corp.example.com",
		"DB.corp.example.com:5432":              "hostname db.corp.example.com",
		"https://app.example.com/login":         "url_glob https://app.example.com/*",
		"https://app.example.com/billing/1":     "url_glob https://app.example.com/billing/*",
		"https://db.corp.example.com/admin":     "hostname db.corp.example.com",
		"https://other.example.com/billing/x":   "hostname .example.com",
		"  https://app.example.com/billing/2  ": "url_glob https://app.example.com/billing/*",
	} {
		r := Resolve(classes, target)
		if !r.Known || r.MatchedBy != want {
			t.Errorf("Resolve(%q) = %+v, want matched by %s", target, r, want)
		}
	}
	for _, target := range []string{"", "nothing.test", "192.0.2.1", "example.com", "-v", "https://"} {
		if r := Resolve(classes, target); r.Known {
			t.Errorf("Resolve(%q) = %+v, want unclassified", target, r)
		}
	}
}

func TestResolveTieGoesToTheMoreCritical(t *testing.T) {
	t.Parallel()
	a := class(Normal, sandbox.Targets{Hostnames: []string{".example.com"}})
	a.Note = "first"
	b := class(High, sandbox.Targets{Hostnames: []string{".example.com"}})
	b.Note = "stricter"
	c := class(High, sandbox.Targets{Hostnames: []string{".example.com"}})
	c.Note = "later"
	for _, order := range [][]Class{{a, b, c}, {b, a, c}, {a, c, b}} {
		want := "stricter"
		if order[1].Note == "later" {
			want = "later"
		}
		if r := Resolve(order, "web.example.com"); r.Class.Criticality != High || r.Class.Note != want {
			t.Errorf("tie in %v resolved to %+v, want the first high class (%s)", []string{order[0].Note, order[1].Note, order[2].Note}, r.Class, want)
		}
	}
}

// FuzzResolve never panics, and whatever it resolves to is one of the classes.
func FuzzResolve(f *testing.F) {
	for _, s := range []string{"10.1.2.3", "https://app.example.com/billing/1", "db.corp.example.com:5432", "[::1]:80", "http://[", ""} {
		f.Add(s)
	}
	classes := []Class{
		class(Low, sandbox.Targets{CIDRs: []string{"10.0.0.0/8", "::1", "bad"}}),
		class(High, sandbox.Targets{Hostnames: []string{".example.com", ""}, URLGlobs: []string{"https://app.example.com/*", "[", ""}}),
	}
	f.Fuzz(func(t *testing.T, target string) {
		r := Resolve(classes, target)
		if r.Known && r.Class.Criticality != Low && r.Class.Criticality != High {
			t.Fatalf("resolved to a class not declared: %+v", r)
		}
	})
}
