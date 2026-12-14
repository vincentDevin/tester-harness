package vercmp

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// compare orders two versions as the tests write them.
func compare(a, b string) (int, error) {
	va, err := Parse(a)
	if err != nil {
		return 0, err
	}
	vb, err := Parse(b)
	if err != nil {
		return 0, err
	}
	return va.Compare(vb), nil
}

func TestCompareOrders(t *testing.T) {
	// Each row is strictly ascending.
	for _, row := range [][]string{
		{"1.2.9", "1.2.10", "1.10", "2"},
		{"1.27.0", "1.27.5", "1.29.1"},
		{"9.6", "9.6p1", "9.6p2", "9.6.1"},
		{"1.0dev1", "1.0a1", "1.0b2", "1.0pre1", "1.0rc1", "1.0", "1.0.1"},
		{"1.0~git5", "1.0~1", "1.0~rc1", "1.0", "1.0a"},
		{"1.1.1", "1.1.1a", "1.1.1b", "1.1.2"},
		{"2.4.49", "2.4.49-1ubuntu1", "2.4.49-1ubuntu2", "2.4.50"},
		{"7.4.8", "7.4.10", "8.6.4"},
		{"99", "1:0.1", "1:2.0", "2:0.1"},
		{"1.0", "1.0.0.1", "1.0.1"},
		{"18446744073709551615", "18446744073709551616", "100000000000000000000000"},
	} {
		for i := 0; i+1 < len(row); i++ {
			if c, err := compare(row[i], row[i+1]); err != nil || c != -1 {
				t.Errorf("compare(%q, %q) = %d, %v, want -1", row[i], row[i+1], c, err)
			}
			if c, _ := compare(row[i+1], row[i]); c != 1 {
				t.Errorf("compare(%q, %q) = %d, want 1", row[i+1], row[i], c)
			}
		}
	}
}

func TestCompareEqual(t *testing.T) {
	for _, pair := range [][2]string{
		{"1.2", "1.2.0"}, {"1.2", "1.2.0.0"}, {"v1.2.3", "1.2.3"}, {"1.2-3", "1.2.3"}, {"1.2_3", "1.2+3"},
		{"01.002", "1.2"}, {"1.0a1", "1.0alpha1"}, {"2.0b3", "2.0beta3"}, {"1.0c1", "1.0rc1"}, {"1.0preview", "1.0pre"},
		{"1.0RC1", "1.0rc1"}, {"0:1.2", "1.2"}, {" 1.2 ", "1.2"}, {"0", "0.0"},
	} {
		if c, err := compare(pair[0], pair[1]); err != nil || c != 0 {
			t.Errorf("compare(%q, %q) = %d, %v, want 0", pair[0], pair[1], c, err)
		}
	}
}

func TestParseRefusesWhatItCannotOrder(t *testing.T) {
	for _, s := range []string{
		"", "   ", "latest", "stable", "1.2 beta", "1.2/3", "1.2@3", ":1.2", "a:1.2", "1:2:3",
		strings.Repeat("1", maxLen+1), strings.Repeat("1.", maxSegments) + "1",
	} {
		if _, err := Parse(s); !errors.Is(err, ErrUnordered) {
			t.Errorf("Parse(%q) = %v, want ErrUnordered", s, err)
		}
		if _, err := compare(s, "1"); err == nil {
			t.Errorf("compare(%q, 1) ordered it", s)
		}
		if _, err := compare("1", s); err == nil {
			t.Errorf("compare(1, %q) ordered it", s)
		}
	}
	if v, err := Parse("v1.2"); err != nil || v.raw != "v1.2" {
		t.Errorf("Parse(v1.2) = %q, %v, want it kept as given", v.raw, err)
	}
}

// corpus is versions as scanners and advisories write them.
var corpus = []string{
	"0", "1", "1.0", "1.0.0", "1.0.1", "1.0a", "1.0a1", "1.0alpha1", "1.0b2", "1.0rc1", "1.0rc2", "1.0~rc1", "1.0~git5", "1.0~1",
	"1.0dev1", "1.0pre1", "1.0preview", "1.1.1", "1.1.1a", "1.1.1w", "1.2-3", "1.10", "2", "2.4.49", "2.4.49-1ubuntu1",
	"2.4.50", "7.4.8", "8.6.4", "9.6", "9.6p1", "9.6.1", "1:0.1", "2:0.1", "1.27.0", "1.29.1", "3.0.0-beta.2", "3.0.0-beta.10",
	"10.11.6-MariaDB", "16.2", "1.2+build5", "20240101", "1.0.0.0.1", "v2.3",
}

// The order is a total order: antisymmetric and transitive over the corpus.
func TestOrderProperties(t *testing.T) {
	vs := make([]Version, len(corpus))
	for i, s := range corpus {
		v, err := Parse(s)
		if err != nil {
			t.Fatalf("Parse(%q): %v", s, err)
		}
		vs[i] = v
	}
	for _, a := range vs {
		same := a
		if a.Compare(same) != 0 {
			t.Errorf("%q is not equal to itself", a.raw)
		}
		for _, b := range vs {
			if a.Compare(b) != -b.Compare(a) {
				t.Errorf("Compare(%q, %q) is not antisymmetric", a.raw, b.raw)
			}
			for _, c := range vs {
				if a.Compare(b) <= 0 && b.Compare(c) <= 0 && a.Compare(c) > 0 {
					t.Errorf("%q <= %q <= %q but %q > %q", a.raw, b.raw, c.raw, a.raw, c.raw)
				}
			}
		}
	}
	sorted := slices.Clone(vs)
	slices.SortFunc(sorted, Version.Compare)
	for i := 0; i+1 < len(sorted); i++ {
		if sorted[i].Compare(sorted[i+1]) > 0 {
			t.Fatalf("sorting left %q before %q", sorted[i].raw, sorted[i+1].raw)
		}
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range corpus {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		v, err := Parse(s)
		if err != nil {
			if !errors.Is(err, ErrUnordered) {
				t.Fatalf("Parse(%q) = %v, not ErrUnordered", s, err)
			}
			return
		}
		same := v
		if v.Compare(same) != 0 {
			t.Fatalf("%q is not equal to itself", s)
		}
	})
}

func FuzzOrder(f *testing.F) {
	for i := range corpus {
		f.Add(corpus[i], corpus[(i+7)%len(corpus)], corpus[(i+13)%len(corpus)])
	}
	f.Fuzz(func(t *testing.T, x, y, z string) {
		a, errA := Parse(x)
		b, errB := Parse(y)
		c, errC := Parse(z)
		if errA != nil || errB != nil || errC != nil {
			return
		}
		if a.Compare(b) != -b.Compare(a) {
			t.Fatalf("compare(%q, %q) is not antisymmetric", x, y)
		}
		if a.Compare(b) <= 0 && b.Compare(c) <= 0 && a.Compare(c) > 0 {
			t.Fatalf("%q <= %q <= %q but %q > %q", x, y, z, x, z)
		}
	})
}
