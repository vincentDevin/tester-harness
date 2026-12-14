package vercmp

import (
	"errors"
	"testing"
)

func TestParseConstraint(t *testing.T) {
	for _, tc := range []struct {
		constraint string
		in, out    []string
		text       string
	}{
		{"< 1.29.1", []string{"1.29.0", "1.0", "1.29.1rc1"}, []string{"1.29.1", "1.29.2", "2"}, "< 1.29.1"},
		{"<= 2.4.49", []string{"2.4.49", "2.4.0"}, []string{"2.4.49-1ubuntu1", "2.4.50"}, "<= 2.4.49"},
		{">= 1.27.0, < 1.27.5", []string{"1.27.0", "1.27.4"}, []string{"1.26.9", "1.27.5"}, ">= 1.27.0, < 1.27.5"},
		{"> 7.0,<=7.4.8", []string{"7.4.8", "7.0.1"}, []string{"7.0", "7.4.9"}, "> 7.0, <= 7.4.8"},
		{"= 2.4.49", []string{"2.4.49", "2.4.49.0"}, []string{"2.4.50", "2.4.48"}, "= 2.4.49"},
		{"2.4.49", []string{"2.4.49"}, []string{"2.4.50"}, "= 2.4.49"},
		{"== 1.0", []string{"1.0.0"}, []string{"1.0.1"}, "= 1.0"},
		{"< 1.0 || >= 2.0, < 2.3", []string{"0.9", "2.2"}, []string{"1.5", "2.3"}, "< 1.0 || >= 2.0, < 2.3"},
		{"*", []string{"0.1", "99"}, nil, "*"},
	} {
		r, err := ParseConstraint(tc.constraint)
		if err != nil {
			t.Fatalf("ParseConstraint(%q): %v", tc.constraint, err)
		}
		for _, v := range tc.in {
			if ok, c := r.Contains(v); !ok || c != Exact {
				t.Errorf("%q does not contain %q (%s)", tc.constraint, v, c)
			}
		}
		for _, v := range tc.out {
			if ok, c := r.Contains(v); ok || c != Exact {
				t.Errorf("%q contains %q (%s)", tc.constraint, v, c)
			}
		}
		if got := r.String(); got != tc.text {
			t.Errorf("%q reads back as %q, want %q", tc.constraint, got, tc.text)
		}
	}
}

func TestParseConstraintRefuses(t *testing.T) {
	for _, s := range []string{
		"", "||", "< 1.0 ||", "< latest", "<< 1.0", "!= 1.0", "=< 1.0", "< 1.0, < 2.0", "> 1.0, >= 2.0",
		"= 1.0, < 2.0", "< 2.0, = 1.0", "< 1.0,",
	} {
		if _, err := ParseConstraint(s); !errors.Is(err, ErrRange) {
			t.Errorf("ParseConstraint(%q) = %v, want ErrRange", s, err)
		}
	}
}

// A version that cannot be ordered is never guessed in or out.
func TestContainsUnparsed(t *testing.T) {
	r, err := ParseConstraint("< 9.0")
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"", "latest", "OpenSSH_for_Windows"} {
		if ok, c := r.Contains(v); ok || c != Unparsed {
			t.Errorf("Contains(%q) = %v, %s, want false, unparsed", v, ok, c)
		}
	}
}

func TestFromEvents(t *testing.T) {
	for _, tc := range []struct {
		name    string
		events  []Event
		in, out []string
		text    string
	}{
		{"introduced and fixed", []Event{{Introduced: "1.27.0"}, {Fixed: "1.27.5"}},
			[]string{"1.27.0", "1.27.4"}, []string{"1.26", "1.27.5"}, ">= 1.27.0, < 1.27.5"},
		{"from the first version", []Event{{Introduced: "0"}, {Fixed: "7.4.9"}},
			[]string{"0.1", "7.4.8"}, []string{"7.4.9"}, "< 7.4.9"},
		{"last affected", []Event{{Introduced: "2.0"}, {LastAffected: "2.4.49"}},
			[]string{"2.4.49"}, []string{"2.4.50", "1.9"}, ">= 2.0, <= 2.4.49"},
		{"still open", []Event{{Introduced: "3.1"}},
			[]string{"3.1", "40"}, []string{"3.0"}, ">= 3.1"},
		{"two ranges, given out of order", []Event{{Fixed: "2.3"}, {Introduced: "2.0"}, {Fixed: "1.5"}, {Introduced: "1.0"}, {Limit: "abc123"}},
			[]string{"1.2", "2.1"}, []string{"0.9", "1.5", "1.9", "2.3"}, ">= 1.0, < 1.5 || >= 2.0, < 2.3"},
		{"a fix before anything was introduced", []Event{{Fixed: "0.5"}, {Introduced: "1.0"}, {Introduced: "1.2"}, {Fixed: "1.4"}},
			[]string{"1.0", "1.3"}, []string{"0.4", "1.4"}, ">= 1.0, < 1.4"},
	} {
		r, err := FromEvents(tc.events)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		for _, v := range tc.in {
			if ok, _ := r.Contains(v); !ok {
				t.Errorf("%s: %q is not affected", tc.name, v)
			}
		}
		for _, v := range tc.out {
			if ok, _ := r.Contains(v); ok {
				t.Errorf("%s: %q is affected", tc.name, v)
			}
		}
		if got := r.String(); got != tc.text {
			t.Errorf("%s reads as %q, want %q", tc.name, got, tc.text)
		}
	}
}

func TestFromEventsRefuses(t *testing.T) {
	for name, events := range map[string][]Event{
		"no events":                 nil,
		"only a fix":                {{Fixed: "1.0"}},
		"only a limit":              {{Limit: "abc"}},
		"an event setting two":      {{Introduced: "1.0", Fixed: "2.0"}},
		"an event setting none":     {{}},
		"a version it cannot order": {{Introduced: "1.0"}, {Fixed: "the next one"}},
	} {
		if _, err := FromEvents(events); !errors.Is(err, ErrRange) {
			t.Errorf("%s: %v, want ErrRange", name, err)
		}
	}
}

func FuzzParseConstraint(f *testing.F) {
	for _, s := range []string{"< 1.29.1", ">= 1.27.0, < 1.27.5", "= 2.4.49", "< 1.0 || >= 2.0", "*", "<= 9.6p1"} {
		f.Add(s, "1.27.3")
	}
	f.Fuzz(func(t *testing.T, constraint, version string) {
		r, err := ParseConstraint(constraint)
		if err != nil {
			return
		}
		ok, c := r.Contains(version)
		if c == Unparsed && ok {
			t.Fatalf("%q contains %q without ordering it", constraint, version)
		}
		again, err := ParseConstraint(r.String())
		if err != nil {
			t.Fatalf("%q reads back as %q, which does not parse: %v", constraint, r.String(), err)
		}
		if ok2, _ := again.Contains(version); ok2 != ok {
			t.Fatalf("%q and its reading %q disagree on %q", constraint, r.String(), version)
		}
	})
}
