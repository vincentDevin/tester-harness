package priority_test

import (
	"errors"
	"os"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"tester-harness/internal/priority"
)

// pinnedDigests records the digest of every built-in policy version. Changing
// what default.yaml decides without bumping its version fails here; after a
// bump, add the new version's digest below and keep the old ones.
var pinnedDigests = map[string]string{
	"default@1": "59ed98b98c4f1e53a0cadb3c517f6f5899f24febf92d9ca7cc6312909672b08c",
	"default@2": "394fb6e4150d0fd343a42cc0e0f4f3c0c482f7eb499efb373dbc45e09b8aed28",
	"default@3": "033b5f843dd33c9a89352ab3406bb4fb8248ae24ca2d0b37b528c66dafe9db3c",
}

// TestDefaultV2KeepsEveryV1Decision: version 2 only adds the critical rows.
// testdata/default-v1.yaml is version 1 as it shipped.
func TestDefaultV2KeepsEveryV1Decision(t *testing.T) {
	raw, err := os.ReadFile("testdata/default-v1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var v1 struct {
		Version int        `yaml:"version"`
		Rows    [][]string `yaml:"rows"`
	}
	if err := yaml.Unmarshal(raw, &v1); err != nil || v1.Version != 1 || len(v1.Rows) != 48 {
		t.Fatalf("version 1 fixture = version %d, %d rows, %v", v1.Version, len(v1.Rows), err)
	}
	for _, r := range v1.Rows {
		in := tuple(t, strings.Join(r[:4], "/"))
		if d := priority.Decide(in); string(d.Outcome) != r[4] || d.Rule != in {
			t.Errorf("%s: version 1 decided %s, version 2 decides %s by %s", in, r[4], d.Outcome, d.Rule)
		}
	}
	for _, r := range []string{"none/no/partial", "poc/no/total", "active/yes/total"} {
		high, crit := priority.Decide(tuple(t, r+"/high")), priority.Decide(tuple(t, r+"/critical"))
		if crit.Outcome.Rank() < high.Outcome.Rank() {
			t.Errorf("%s: critical decides %s, below high's %s", r, crit.Outcome, high.Outcome)
		}
	}
}

func TestDefaultPolicyDigestPinned(t *testing.T) {
	p := priority.Default()
	want, ok := pinnedDigests[p.ID()]
	if !ok {
		t.Fatalf("no pinned digest for %s: add %q to pinnedDigests", p.ID(), p.Digest())
	}
	if p.Digest() != want {
		t.Fatalf("%s now decides differently (digest %s, pinned %s): bump the version in default.yaml and pin the new digest",
			p.ID(), p.Digest(), want)
	}
}

func defaultDoc(t testing.TB) string {
	t.Helper()
	b, err := os.ReadFile("default.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// edit replaces the single occurrence of old in doc.
func edit(t testing.TB, doc, old, repl string) string {
	t.Helper()
	if n := strings.Count(doc, old); n != 1 {
		t.Fatalf("%q occurs %d times in the document, want 1", old, n)
	}
	return strings.Replace(doc, old, repl, 1)
}

func TestDigestIgnoresLayout(t *testing.T) {
	doc := defaultDoc(t)
	bare := regexp.MustCompile(`(?m)^\s*#.*\n`).ReplaceAllString(doc, "")
	bare = regexp.MustCompile(` +`).ReplaceAllString(bare, " ")
	bare = strings.ReplaceAll(bare, "\n", "\r\n")
	p, err := priority.ParsePolicy([]byte(bare))
	if err != nil {
		t.Fatal(err)
	}
	if p.Digest() != priority.Default().Digest() {
		t.Error("stripping comments and whitespace changed the digest")
	}
}

func TestDigestTracksDecisions(t *testing.T) {
	doc := defaultDoc(t)
	base := priority.Default().Digest()
	for name, changed := range map[string]string{
		"row":             edit(t, doc, "[active,      no,          partial,  normal,   track]", "[active, no, partial, normal, attend]"),
		"reading":         edit(t, doc, "asset: normal", "asset: low"),
		"version":         edit(t, doc, "version: 3", "version: 4"),
		"name":            edit(t, doc, "name: default", "name: custom"),
		"epss score":      edit(t, doc, "epss_score: 0.10", "epss_score: 0.20"),
		"epss percentile": edit(t, doc, "epss_percentile: 0.90", "epss_percentile: 0.91"),
		"epss max age":    edit(t, doc, "epss_max_age_days: 2", "epss_max_age_days: 3"),
		"kev max age":     edit(t, doc, "kev_max_age_days: 7", "kev_max_age_days: 8"),
	} {
		p, err := priority.ParsePolicy([]byte(changed))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if p.Digest() == base {
			t.Errorf("changing the %s left the digest unchanged", name)
		}
	}
}

func TestCustomPolicyDecides(t *testing.T) {
	doc := defaultDoc(t)
	doc = edit(t, doc, "name: default", "name: strict")
	doc = edit(t, doc, "version: 3", "version: 4")
	doc = edit(t, doc, "[active,      no,          partial,  normal,   track]", "[active, no, partial, normal, attend]")
	p, err := priority.ParsePolicy([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	d := p.Decide(tuple(t, "active/no/partial/normal"))
	if d.Outcome != priority.OutcomeAttend || d.Policy != "strict@4" || p.ID() != "strict@4" {
		t.Errorf("got %s by %s, want attend by strict@4", d.Outcome, d.Policy)
	}
}

func TestParsePolicyRefuses(t *testing.T) {
	doc := defaultDoc(t)
	const firstRow = "[none,        no,          partial,  low,      track]"
	const secondRow = "[none,        no,          partial,  normal,   track]"
	tests := []struct {
		name string
		doc  string
		want string
	}{
		{"empty document", "", "empty document"},
		{"comment-only document", "# nothing\n", "empty document"},
		{"malformed YAML", "rows: [\n", "did not find expected"},
		{"misspelt key", doc + "extra: 1\n", "field extra not found"},
		{"misspelt reading", edit(t, doc, "  impact: partial", "  impcat: partial"), "field impcat not found"},
		{"two documents", doc + "---\nname: other\n", "more than one YAML document"},
		{"upper-case name", edit(t, doc, "name: default", "name: Default"), `name "Default"`},
		{"empty name", edit(t, doc, "name: default", "name: ''"), `name ""`},
		{"version zero", edit(t, doc, "version: 3", "version: 0"), "version must be 1 or more"},
		{"epss score out of range", edit(t, doc, "epss_score: 0.10", "epss_score: 1.5"), "exploitation.epss.score must be in [0,1]"},
		{"epss percentile negative", edit(t, doc, "epss_percentile: 0.90", "epss_percentile: -0.1"), "exploitation.epss.percentile must be in [0,1]"},
		{"epss max age zero", edit(t, doc, "epss_max_age_days: 2", "epss_max_age_days: 0"), "exploitation.epss.max_age_days must be 1 or more"},
		{"kev max age zero", edit(t, doc, "kev_max_age_days: 7", "kev_max_age_days: 0"), "exploitation.kev.max_age_days must be 1 or more"},
		{"reading missing", edit(t, doc, "  asset: normal\n", ""), `unknown.asset must be one of low, normal, high, critical, got ""`},
		{"reading not a value", edit(t, doc, "  impact: partial", "  impact: most"), `unknown.impact must be one of partial, total, got "most"`},
		{"reading the highest value", edit(t, doc, "  exploitation: none", "  exploitation: active"), "unknown.exploitation may not read as active, the highest value"},
		{"reading yes", edit(t, doc, "  automatable: no", "  automatable: yes"), "unknown.automatable may not read as yes"},
		{"too few cells", edit(t, doc, firstRow, "[none, no, partial, low]"), "row 1: want 5 cells"},
		{"unrecognised value", edit(t, doc, firstRow, "[none, no, partial, lowest, track]"), "row 1: none/no/partial/lowest is not a combination of known values"},
		{"unknown in a row", edit(t, doc, firstRow, "[none, no, partial, unknown, track]"), "row 1: none/no/partial/unknown is not a combination"},
		{"bad outcome", edit(t, doc, firstRow, "[none, no, partial, low, later]"), `row 1: outcome must be one of track, attend, act, got "later"`},
		{"duplicate row", edit(t, doc, secondRow, firstRow), "row 2: none/no/partial/low is listed twice"},
		{"one row missing", edit(t, doc, "  - "+secondRow+"\n", ""), "1 of 64 rows missing: none/no/partial/normal"},
		{"no rows", strings.SplitAfter(doc, "rows:\n")[0] + "  []\n", "64 of 64 rows missing: none/no/partial/low, none/no/partial/normal, none/no/partial/high and 61 more"},
		{"not monotone", edit(t, doc, "[active,      yes,         total,    high,     act]", "[active, yes, total, high, track]"), "not monotone: proven/yes/total/high is act but active/yes/total/high is only track"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p, err := priority.ParsePolicy([]byte(tc.doc))
			if err == nil {
				t.Fatalf("parsed as %s, want an error", p.ID())
			}
			if !errors.Is(err, priority.ErrInvalidPolicy) {
				t.Errorf("error %v does not wrap ErrInvalidPolicy", err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q\ndoes not mention %q", err, tc.want)
			}
		})
	}
}

func TestParsePolicyReportsEveryBadReading(t *testing.T) {
	doc := defaultDoc(t)
	doc = edit(t, doc, "  exploitation: none", "  exploitation: active")
	doc = edit(t, doc, "  asset: normal", "  asset: critical")
	_, err := priority.ParsePolicy([]byte(doc))
	if err == nil {
		t.Fatal("want an error")
	}
	for _, want := range []string{"unknown.exploitation", "unknown.asset"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %s", err, want)
		}
	}
}

func TestBuiltInPolicyMustParse(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Error("an invalid built-in policy did not panic")
		}
	}()
	priority.MustParsePolicy([]byte("name: broken\n"))
}
