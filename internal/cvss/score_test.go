package cvss_test

import (
	"fmt"
	"math"
	"strings"
	"testing"

	"tester-harness/internal/cvss"
)

// TestBaseScoreSpecificationExamples checks the base score of every example
// in FIRST's "CVSS v3.1 Examples" document against the score it prints.
func TestBaseScoreSpecificationExamples(t *testing.T) {
	examples := []struct {
		name   string
		vector string
		want   float64
	}{
		{"CVE-2013-0375", "AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N", 6.4},
		{"CVE-2014-3566", "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", 3.1},
		{"CVE-2012-1516", "AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 9.9},
		{"CVE-2009-0783", "AV:L/AC:L/PR:H/UI:N/S:U/C:L/I:L/A:L", 4.2},
		{"CVE-2012-0384", "AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", 7.2},
		{"CVE-2015-1098", "AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 7.8},
		{"CVE-2014-0160", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5},
		{"CVE-2014-6271", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8},
		{"CVE-2008-1447", "AV:N/AC:H/PR:N/UI:N/S:C/C:N/I:H/A:N", 6.8},
		{"CVE-2014-2005", "AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 6.8},
		{"CVE-2010-0467", "AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N", 5.8},
		{"CVE-2012-1342", "AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:L/A:N", 5.8},
		{"CVE-2013-6014", "AV:A/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:H", 9.3},
		{"CVE-2019-7551", "AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:H", 9.0},
		{"CVE-2009-0658", "AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 7.8},
		{"CVE-2011-1265", "AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.8},
		{"CVE-2014-2019", "AV:P/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N", 4.6},
		{"CVE-2015-0970", "AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 8.8},
		{"CVE-2014-0224", "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N", 7.4},
		{"CVE-2012-5376", "AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H", 9.6},
		{"CVE-2016-1645", "AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 8.8},
		{"CVE-2016-0128", "AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N", 6.8},
		{"CVE-2016-2118", "AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H", 7.5},
		{"CVE-2017-5942", "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1},
		{"CVE-2018-18913", "AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 7.8},
		{"CVE-2016-5558", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L", 8.6},
		{"CVE-2016-5729", "AV:L/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H", 8.2},
		{"CVE-2015-2890", "AV:L/AC:L/PR:H/UI:N/S:U/C:N/I:H/A:H", 6.0},
		{"CVE-2018-3652", "AV:P/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 7.6},
		{"CVE-2019-0884 (Internet Explorer)", "AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H", 7.5},
		{"CVE-2019-0884 (Edge)", "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N", 4.2},
	}
	for _, ex := range examples {
		for _, ver := range []string{"3.1", "3.0"} {
			v := mustParse(t, "CVSS:"+ver+"/"+ex.vector)
			got, ok := v.BaseScore()
			if !ok || got != ex.want {
				t.Errorf("%s (v%s) %s: base score %.1f (ok %t), want %.1f", ex.name, ver, ex.vector, got, ok, ex.want)
			}
		}
	}
}

// v3Severity lists each base metric's values from least to most severe.
var v3Severity = []struct {
	name   string
	values []string
}{
	{"AV", []string{"P", "L", "A", "N"}},
	{"AC", []string{"H", "L"}},
	{"PR", []string{"H", "L", "N"}},
	{"UI", []string{"R", "N"}},
	{"S", []string{"U", "C"}},
	{"C", []string{"N", "L", "H"}},
	{"I", []string{"N", "L", "H"}},
	{"A", []string{"N", "L", "H"}},
}

// everyV3Base calls fn with every combination of v3 base metric values, as
// indexes into v3Severity's value lists.
func everyV3Base(fn func(idx []int)) {
	idx := make([]int, len(v3Severity))
	var walk func(d int)
	walk = func(d int) {
		if d == len(v3Severity) {
			fn(idx)
			return
		}
		for i := range v3Severity[d].values {
			idx[d] = i
			walk(d + 1)
		}
	}
	walk(0)
}

func v3Vector(idx []int) string {
	parts := make([]string, len(idx))
	for d, i := range idx {
		parts[d] = v3Severity[d].name + ":" + v3Severity[d].values[i]
	}
	return "CVSS:3.1/" + strings.Join(parts, "/")
}

// TestBaseScoreProperties scores all 2592 v3.1 base vectors: every score is
// in 0.0-10.0 with one decimal place, is 0.0 exactly when there is no
// confidentiality, integrity or availability impact, and never falls when one
// metric other than scope becomes more severe.
func TestBaseScoreProperties(t *testing.T) {
	scores := map[string]float64{}
	everyV3Base(func(idx []int) {
		s := v3Vector(idx)
		score, ok := mustParse(t, s).BaseScore()
		if !ok {
			t.Fatalf("%s: no base score", s)
		}
		if score < 0 || score > 10 || math.Abs(score*10-math.Round(score*10)) > 1e-9 {
			t.Errorf("%s: score %v is not a one-decimal value in 0.0-10.0", s, score)
		}
		noImpact := idx[5] == 0 && idx[6] == 0 && idx[7] == 0
		if (score == 0) != noImpact {
			t.Errorf("%s: score %.1f, but impact-free is %t", s, score, noImpact)
		}
		scores[s] = score
	})
	if len(scores) != 2592 {
		t.Fatalf("scored %d vectors, want 2592", len(scores))
	}
	everyV3Base(func(idx []int) {
		for d := range v3Severity {
			if v3Severity[d].name == "S" || idx[d]+1 == len(v3Severity[d].values) {
				continue
			}
			lower := v3Vector(idx)
			idx[d]++
			higher := v3Vector(idx)
			idx[d]--
			if scores[higher] < scores[lower] {
				t.Errorf("%s scores %.1f but the more severe %s scores %.1f", lower, scores[lower], higher, scores[higher])
			}
		}
	})
}

func TestBaseScoreIgnoresTemporalAndEnvironmental(t *testing.T) {
	v := mustParse(t, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:U/RL:O/RC:U/CR:L/MAV:P/MC:N")
	if got, _ := v.BaseScore(); got != 9.8 {
		t.Errorf("base score %.1f, want 9.8", got)
	}
}

func TestBaseScoreNotComputedForV4(t *testing.T) {
	if score, ok := mustParse(t, v4Sample).BaseScore(); ok {
		t.Errorf("v4.0 base score %.1f computed; want ok=false", score)
	}
}

func TestRoundup(t *testing.T) {
	tests := []struct{ in, want float64 }{
		{0, 0},
		{0.1 + 0.2, 0.3}, // floating-point error must not round 0.3 up
		{4.0, 4.0},
		{4.000001, 4.0},
		{4.00001, 4.1},
		{4.02, 4.1},
		{9.95, 10.0},
		{10, 10},
	}
	for _, tc := range tests {
		if got := cvss.Roundup(tc.in); got != tc.want {
			t.Errorf("Roundup(%v) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestCheckScore(t *testing.T) {
	const (
		base     = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
		temporal = base + "/E:U/RL:O/RC:U"
	)
	tests := []struct {
		name       string
		vector     string
		score      float64
		verified   bool
		consistent bool
		reason     string
	}{
		{"base score matches", base, 9.8, true, true, ""},
		{"inflated score", base, 10.0, true, false, "the vector's base score is 9.8, not 10.0"},
		{"deflated score", base, 5.0, true, false, "the vector's base score is 9.8, not 5.0"},
		{"out of range", base, 11, true, false, "the vector's base score is 9.8, not 11.0"},
		{"Not Defined metrics are not set", base + "/E:X/MAV:X", 7.0, true, false, "the vector's base score is 9.8, not 7.0"},
		{"base score of a temporal vector", temporal, 9.8, true, true, ""},
		{"other score of a temporal vector", temporal, 8.2, false, false, "8.2 is not the base score 9.8 and may be a temporal or environmental score"},
		{"environmental vector", base + "/CR:H", 9.9, false, false, "may be a temporal or environmental score"},
		{"v4.0", v4Sample, 5.0, false, false, "CVSS 4.0 scores are not computed"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := mustParse(t, tc.vector).CheckScore(tc.score)
			if c.Verified != tc.verified || c.Consistent != tc.consistent {
				t.Errorf("verified %t, consistent %t; want %t, %t (%s)", c.Verified, c.Consistent, tc.verified, tc.consistent, c.Reason)
			}
			if tc.reason == "" && c.Reason != "" || !strings.Contains(c.Reason, tc.reason) {
				t.Errorf("reason %q, want %q", c.Reason, tc.reason)
			}
			if tc.vector != v4Sample && c.Computed != 9.8 {
				t.Errorf("computed %.1f, want 9.8", c.Computed)
			}
		})
	}
}

func ExampleVector_CheckScore() {
	v, err := cvss.Parse("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N")
	if err != nil {
		panic(err)
	}
	c := v.CheckScore(9.1)
	fmt.Println(c.Verified, c.Consistent, c.Reason)
	// Output: true false the vector's base score is 6.1, not 9.1
}
