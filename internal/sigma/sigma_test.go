package sigma

import (
	"reflect"
	"strings"
	"testing"
)

const fullRule = `
title: Suspicious cmd
id: 11111111-1111-1111-1111-111111111111
status: experimental
level: high
description: a test rule
tags:
  - attack.execution
  - attack.t1059.001
  - attack.g0016
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\cmd.exe'
    CommandLine|contains:
      - foo
      - bar
  filter:
    User: SYSTEM
  condition: selection and not filter
`

func TestParseRule(t *testing.T) {
	t.Parallel()
	r, err := Parse([]byte(fullRule))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if r.Title != "Suspicious cmd" || r.Level != "high" || r.Status != "experimental" {
		t.Errorf("header = %+v", r)
	}
	if r.LogSource.Category != "process_creation" || r.LogSource.Product != "windows" {
		t.Errorf("logsource = %+v", r.LogSource)
	}
	sel, ok := r.Selections["selection"]
	if !ok || len(sel.Maps) != 1 || sel.Unsupported != "" {
		t.Fatalf("selection = %+v", sel)
	}
	byField := map[string]FieldMatcher{}
	for _, m := range sel.Maps[0] {
		byField[m.Field] = m
	}
	if img := byField["Image"]; len(img.Modifiers) != 1 || img.Modifiers[0] != "endswith" || len(img.Values) != 1 {
		t.Errorf("Image matcher = %+v", img)
	}
	if cmd := byField["CommandLine"]; cmd.Modifiers[0] != "contains" || len(cmd.Values) != 2 || cmd.Values[1] != "bar" {
		t.Errorf("CommandLine matcher = %+v", cmd)
	}
	want := And{L: Ident{Name: "selection"}, R: Not{X: Ident{Name: "filter"}}}
	if !reflect.DeepEqual(r.Condition, want) {
		t.Errorf("condition = %#v, want %#v", r.Condition, want)
	}
	if err := Supported(r); err != nil {
		t.Errorf("rule should be supported: %v", err)
	}
}

func TestParseListOfMapsAndAll(t *testing.T) {
	t.Parallel()
	rule := `
logsource: {category: webserver}
detection:
  sel:
    - {Field|contains|all: [a, b]}
    - {Other: x}
  condition: sel
`
	r, err := Parse([]byte(rule))
	if err != nil {
		t.Fatal(err)
	}
	sel := r.Selections["sel"]
	if len(sel.Maps) != 2 {
		t.Fatalf("want 2 OR'd maps, got %+v", sel.Maps)
	}
	m := sel.Maps[0][0]
	if m.Field != "Field" || !m.All || len(m.Modifiers) != 1 || m.Modifiers[0] != "contains" || len(m.Values) != 2 {
		t.Errorf("matcher = %+v", m)
	}
}

func TestParseErrors(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"bad yaml":     "title: [unterminated",
		"no detection": "title: x\nlogsource: {category: webserver}\n",
		"no condition": "detection:\n  sel: {A: b}\n",
		"bad condition": `
detection:
  sel: {A: b}
  condition: sel and
`,
	}
	for name, rule := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(rule)); err == nil {
				t.Error("expected a parse error")
			}
		})
	}
}

func TestParseSelectionShapeErrors(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"scalar selection":     "detection:\n  sel: just-a-string\n  condition: sel\n",
		"map value is a map":   "detection:\n  sel: {A: {nested: x}}\n  condition: sel\n",
		"list value has a map": "detection:\n  sel: {A: [ok, {bad: x}]}\n  condition: sel\n",
	}
	for name, rule := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(rule)); err == nil {
				t.Error("expected a parse error")
			}
		})
	}
}

func TestConditionDepthLimited(t *testing.T) {
	t.Parallel()
	deep := strings.Repeat("(", 400) + "a" + strings.Repeat(")", 400)
	if _, err := parseCondition(deep); err == nil {
		t.Error("a deeply nested condition should be rejected, not overflow the stack")
	}
}

func TestParseCondition(t *testing.T) {
	t.Parallel()
	ok := []struct {
		in   string
		want Expr
	}{
		{"sel", Ident{Name: "sel"}},
		{"a and b", And{L: Ident{Name: "a"}, R: Ident{Name: "b"}}},
		{"a or b and c", Or{L: Ident{Name: "a"}, R: And{L: Ident{Name: "b"}, R: Ident{Name: "c"}}}},
		{"not a", Not{X: Ident{Name: "a"}}},
		{"(a or b) and c", And{L: Or{L: Ident{Name: "a"}, R: Ident{Name: "b"}}, R: Ident{Name: "c"}}},
		{"1 of selection*", Quantifier{All: false, Pattern: "selection*"}},
		{"all of them", Quantifier{All: true, Pattern: "them"}},
	}
	for _, c := range ok {
		t.Run(c.in, func(t *testing.T) {
			got, err := parseCondition(c.in)
			if err != nil {
				t.Fatalf("parseCondition(%q): %v", c.in, err)
			}
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("= %#v, want %#v", got, c.want)
			}
		})
	}
	bad := []string{"", "a and", "(a", "a b", "1 of", "a or or b", ")", "of them", "not", "1 sel", "1 and"}
	for _, in := range bad {
		t.Run("bad/"+in, func(t *testing.T) {
			if _, err := parseCondition(in); err == nil {
				t.Errorf("parseCondition(%q) should fail", in)
			}
		})
	}
}

func TestSupported(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, rule, reason string
	}{
		{"base64 modifier", "detection:\n  sel: {CommandLine|base64: x}\n  condition: sel\n", "base64"},
		{"keyword list", "detection:\n  sel: [foo, bar]\n  condition: sel\n", "keyword-list"},
		{"aggregation", "detection:\n  sel: {A: b}\n  condition: sel | count() > 5\n", "aggregation"},
		{"correlation", "title: c\ncorrelation:\n  type: event_count\n", "correlation"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, err := Parse([]byte(c.rule))
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			err = Supported(r)
			if err == nil || !strings.Contains(err.Error(), c.reason) {
				t.Errorf("Supported = %v, want a reason mentioning %q", err, c.reason)
			}
		})
	}
}

func TestParseTags(t *testing.T) {
	t.Parallel()
	got := ParseTags([]string{"attack.execution", "attack.t1059.001", "ATTACK.T1003", "attack.g0016", "attack.t1059.001", "not-a-tag"})
	want := []string{"T1059.001", "T1003"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ParseTags = %v, want %v", got, want)
	}
	if got := ParseTags(nil); got != nil {
		t.Errorf("ParseTags(nil) = %v, want nil", got)
	}
}
