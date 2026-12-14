package sigma

import (
	"fmt"
	"strings"
	"testing"
)

func compileYAML(t *testing.T, rule string) CompiledRule {
	t.Helper()
	r, err := Parse([]byte(rule))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	cr, err := Compile(r)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	return cr
}

func webEvent(fields map[string]string) Event {
	return Event{LogSource: LogSource{Category: "webserver"}, Fields: fields}
}

func TestMatchModifiers(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, rule string
		fields     map[string]string
		want       bool
	}{
		{"eq case-insensitive", "logsource: {category: webserver}\ndetection: {sel: {Method: POST}, condition: sel}",
			map[string]string{"Method": "post"}, true},
		{"eq miss", "logsource: {category: webserver}\ndetection: {sel: {Method: POST}, condition: sel}",
			map[string]string{"Method": "GET"}, false},
		{"wildcard star", "logsource: {category: webserver}\ndetection: {sel: {Path: '/admin/*'}, condition: sel}",
			map[string]string{"Path": "/admin/users"}, true},
		{"wildcard question", "logsource: {category: webserver}\ndetection: {sel: {Code: 'x?z'}, condition: sel}",
			map[string]string{"Code": "xyz"}, true},
		{"contains", "logsource: {category: webserver}\ndetection: {sel: {UA|contains: sqlmap}, condition: sel}",
			map[string]string{"UA": "Mozilla sqlMap/1.0"}, true},
		{"startswith", "logsource: {category: webserver}\ndetection: {sel: {Path|startswith: /api}, condition: sel}",
			map[string]string{"Path": "/api/v1"}, true},
		{"endswith", "logsource: {category: webserver}\ndetection: {sel: {Path|endswith: .php}, condition: sel}",
			map[string]string{"Path": "/shell.php"}, true},
		{"re", "logsource: {category: webserver}\ndetection: {sel: {UA|re: 'curl/[0-9]+'}, condition: sel}",
			map[string]string{"UA": "curl/8"}, true},
		{"cidr hit", "logsource: {category: webserver}\ndetection: {sel: {Src|cidr: 10.0.0.0/8}, condition: sel}",
			map[string]string{"Src": "10.1.2.3"}, true},
		{"cidr miss", "logsource: {category: webserver}\ndetection: {sel: {Src|cidr: 10.0.0.0/8}, condition: sel}",
			map[string]string{"Src": "192.0.2.9"}, false},
		{"list ORs", "logsource: {category: webserver}\ndetection: {sel: {Method: [GET, POST]}, condition: sel}",
			map[string]string{"Method": "POST"}, true},
		{"all AND hit", "logsource: {category: webserver}\ndetection: {sel: {Flags|contains|all: [a, b]}, condition: sel}",
			map[string]string{"Flags": "x a y b z"}, true},
		{"all AND miss", "logsource: {category: webserver}\ndetection: {sel: {Flags|contains|all: [a, b]}, condition: sel}",
			map[string]string{"Flags": "x a y"}, false},
		{"absent field", "logsource: {category: webserver}\ndetection: {sel: {Nope: x}, condition: sel}",
			map[string]string{"Method": "GET"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cr := compileYAML(t, c.rule)
			got, _ := cr.Match(webEvent(c.fields))
			if got != c.want {
				t.Errorf("Match = %v, want %v", got, c.want)
			}
		})
	}
}

func TestMatchConditions(t *testing.T) {
	t.Parallel()
	rule := `
logsource: {category: webserver}
detection:
  sel: {Path|startswith: /api}
  filter: {User: SYSTEM}
  a: {Code: '1'}
  b: {Code: '2'}
  condition: CONDITION
`
	cases := []struct {
		cond   string
		fields map[string]string
		want   bool
	}{
		{"sel and not filter", map[string]string{"Path": "/api/x", "User": "alice"}, true},
		{"sel and not filter", map[string]string{"Path": "/api/x", "User": "SYSTEM"}, false},
		{"a or b", map[string]string{"Code": "2"}, true},
		{"a or b", map[string]string{"Code": "9"}, false},
		{"1 of them", map[string]string{"Path": "/api/x"}, true},
		{"all of them", map[string]string{"Path": "/api/x", "Code": "1"}, false},
		{"1 of a*", map[string]string{"Code": "1"}, true},  // only "a" starts with "a"; it matches
		{"1 of a*", map[string]string{"Code": "9"}, false}, // "a" does not match
	}
	for _, c := range cases {
		t.Run(c.cond+"/"+c.fields["Path"]+c.fields["Code"]+c.fields["User"], func(t *testing.T) {
			cr := compileYAML(t, strings.Replace(rule, "CONDITION", c.cond, 1))
			if got, _ := cr.Match(webEvent(c.fields)); got != c.want {
				t.Errorf("%q on %v = %v, want %v", c.cond, c.fields, got, c.want)
			}
		})
	}
}

func TestMatchLogsourceGating(t *testing.T) {
	t.Parallel()
	cr := compileYAML(t, "logsource: {category: process_creation, product: windows}\ndetection: {sel: {Image: x}, condition: sel}")
	// Selection would match, but the event's logsource does not.
	if got, _ := cr.Match(Event{LogSource: LogSource{Category: "webserver"}, Fields: map[string]string{"Image": "x"}}); got {
		t.Error("a webserver event must not match a process_creation rule")
	}
	if got, _ := cr.Match(Event{LogSource: LogSource{Category: "process_creation", Product: "windows"}, Fields: map[string]string{"Image": "x"}}); !got {
		t.Error("a matching logsource should match")
	}
	// An empty rule logsource matches any event.
	emptyRule := compileYAML(t, "detection: {sel: {Image: x}, condition: sel}")
	if got, _ := emptyRule.Match(Event{LogSource: LogSource{Category: "dns"}, Fields: map[string]string{"Image": "x"}}); !got {
		t.Error("an empty rule logsource should match any event")
	}
}

func TestMatchExplains(t *testing.T) {
	t.Parallel()
	cr := compileYAML(t, "logsource: {category: webserver}\ndetection: {sel: {Path|contains: admin, Method: GET}, filter: {User: SYSTEM}, condition: sel and not filter}")
	ok, sels := cr.Match(webEvent(map[string]string{"Path": "/admin", "Method": "GET", "User": "alice"}))
	if !ok || len(sels) != 1 || sels[0].Name != "sel" {
		t.Fatalf("match=%v sels=%+v", ok, sels)
	}
	if len(sels[0].Fields) != 2 {
		t.Errorf("want both fields reported, got %v", sels[0].Fields)
	}
}

func TestCompileRejectsUnsupportedAndBadRegex(t *testing.T) {
	t.Parallel()
	unsupported, err := Parse([]byte("detection: {sel: {A|base64: x}, condition: sel}"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Compile(unsupported); err == nil {
		t.Error("an unsupported modifier should fail Compile")
	}
	badRE, err := Parse([]byte("detection: {sel: {A|re: '('}, condition: sel}"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Compile(badRE); err == nil {
		t.Error("a regex that does not compile should fail Compile")
	}
	// Match's convenience form surfaces the same error.
	if _, _, err := Match(badRE, webEvent(nil)); err == nil {
		t.Error("Match should return the compile error")
	}
}

func TestMatchWildcardEscapeAndCIDRJunk(t *testing.T) {
	t.Parallel()
	// A backslash-escaped star is a literal star, not "any".
	esc := compileYAML(t, "logsource: {category: webserver}\ndetection: {sel: {Path: 'a\\*b'}, condition: sel}")
	if got, _ := esc.Match(webEvent(map[string]string{"Path": "a*b"})); !got {
		t.Error(`a\*b should match the literal "a*b"`)
	}
	if got, _ := esc.Match(webEvent(map[string]string{"Path": "aXXb"})); got {
		t.Error(`a\*b should not match "aXXb"`)
	}
	// A CIDR matcher rejects an event value that is not an address.
	cidr := compileYAML(t, "logsource: {category: webserver}\ndetection: {sel: {Src|cidr: 10.0.0.0/8}, condition: sel}")
	if got, _ := cidr.Match(webEvent(map[string]string{"Src": "not-an-ip"})); got {
		t.Error("a non-address event value must not match a CIDR")
	}
}

func TestMatchQuantifierAllAndNoMatch(t *testing.T) {
	t.Parallel()
	rule := "logsource: {category: webserver}\ndetection: {a1: {X: '1'}, a2: {Y: '2'}, condition: CONDITION}"
	all := compileYAML(t, strings.Replace(rule, "CONDITION", "all of a*", 1))
	if got, _ := all.Match(webEvent(map[string]string{"X": "1"})); got {
		t.Error("all of a* should need every a* selection to match")
	}
	if got, _ := all.Match(webEvent(map[string]string{"X": "1", "Y": "2"})); !got {
		t.Error("all of a* should fire when every a* selection matches")
	}
	// A pattern matching no selection never fires.
	none := compileYAML(t, strings.Replace(rule, "CONDITION", "1 of z*", 1))
	if got, _ := none.Match(webEvent(map[string]string{"X": "1"})); got {
		t.Error("1 of z* should not fire when no selection matches the pattern")
	}
}

func TestCompileRejectsOverlongRegex(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("a", maxRegexLen+1)
	r, err := Parse([]byte("detection: {sel: {A|re: '" + long + "'}, condition: sel}"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Compile(r); err == nil {
		t.Error("an over-long regex should fail Compile")
	}
}

func TestMatchConvenience(t *testing.T) {
	t.Parallel()
	r, err := Parse([]byte("logsource: {category: webserver}\ndetection: {sel: {Method: POST}, condition: sel}"))
	if err != nil {
		t.Fatal(err)
	}
	ok, sels, err := Match(r, webEvent(map[string]string{"Method": "POST"}))
	if err != nil || !ok || len(sels) != 1 {
		t.Fatalf("Match = %v, %+v, %v", ok, sels, err)
	}
}

func BenchmarkMatchPack(b *testing.B) {
	const n = 2000
	rules := make([]CompiledRule, 0, n)
	for i := range n {
		r, err := Parse(fmt.Appendf(nil,
			"logsource: {category: webserver}\ndetection: {sel: {Path|contains: seg%d, Method: GET}, condition: sel}", i))
		if err != nil {
			b.Fatal(err)
		}
		cr, err := Compile(r)
		if err != nil {
			b.Fatal(err)
		}
		rules = append(rules, cr)
	}
	ev := webEvent(map[string]string{"Path": "/a/seg1234/b", "Method": "GET"})
	for b.Loop() {
		for _, cr := range rules {
			cr.Match(ev)
		}
	}
}
