package cvss_test

import (
	"errors"
	"strings"
	"testing"

	"tester-harness/internal/cvss"
)

// v4Sample is the example vector from the CVSS v4.0 specification.
const v4Sample = "CVSS:4.0/AV:P/AC:H/AT:P/PR:L/UI:P/VC:H/VI:H/VA:H/SC:L/SI:L/SA:L/E:A/S:P/AU:Y/R:A/V:D/RE:L/U:Red"

func mustParse(t testing.TB, s string) cvss.Vector {
	t.Helper()
	v, err := cvss.Parse(s)
	if err != nil {
		t.Fatalf("Parse(%q): %v", s, err)
	}
	return v
}

func TestParseValid(t *testing.T) {
	tests := []struct {
		name      string
		in        string
		version   cvss.Version
		canonical string
	}{
		{
			name:      "v3.1 base",
			in:        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			version:   cvss.V31,
			canonical: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		},
		{
			name:      "v3.1 in another order, with an explicit Not Defined",
			in:        "CVSS:3.1/S:U/AV:N/AC:L/PR:H/UI:N/C:L/I:L/A:N/E:F/RL:X",
			version:   cvss.V31,
			canonical: "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:L/I:L/A:N/E:F",
		},
		{
			name:      "v3.1 with every metric",
			in:        "CVSS:3.1/AV:L/AC:H/PR:L/UI:R/S:C/C:L/I:N/A:H/E:P/RL:O/RC:R/CR:H/IR:L/AR:M/MAV:A/MAC:L/MPR:N/MUI:N/MS:U/MC:H/MI:L/MA:N",
			version:   cvss.V31,
			canonical: "CVSS:3.1/AV:L/AC:H/PR:L/UI:R/S:C/C:L/I:N/A:H/E:P/RL:O/RC:R/CR:H/IR:L/AR:M/MAV:A/MAC:L/MPR:N/MUI:N/MS:U/MC:H/MI:L/MA:N",
		},
		{
			name:      "v3.0",
			in:        "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			version:   cvss.V30,
			canonical: "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		},
		{
			name:      "surrounding white space",
			in:        "  CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H\n",
			version:   cvss.V31,
			canonical: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		},
		{
			name:      "v4.0 specification sample",
			in:        v4Sample,
			version:   cvss.V40,
			canonical: v4Sample,
		},
		{
			name:      "v4.0 base with safety environmental values",
			in:        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:X/MSI:S/MSA:S",
			version:   cvss.V40,
			canonical: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/MSI:S/MSA:S",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			v := mustParse(t, tc.in)
			if v.Version() != tc.version {
				t.Errorf("version = %q, want %q", v.Version(), tc.version)
			}
			if got := v.String(); got != tc.canonical {
				t.Errorf("String()\n got %s\nwant %s", got, tc.canonical)
			}
			if again := mustParse(t, v.String()); again.String() != v.String() {
				t.Errorf("canonical form does not round-trip: %s", again)
			}
		})
	}
}

func TestParseRefuses(t *testing.T) {
	const v31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"empty", "", "missing the CVSS: prefix"},
		{"no prefix", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "missing the CVSS: prefix"},
		{"lower-case prefix", strings.ToLower(v31), "missing the CVSS: prefix"},
		{"v2-era version", "CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P", `unsupported version "2.0"`},
		{"no version", "CVSS:", `unsupported version ""`},
		{"no metrics", "CVSS:3.1", "missing base metric AV, AC, PR, UI, S, C, I, A"},
		{"some base metrics missing", "CVSS:3.1/AV:N/AC:L/PR:N", "missing base metric UI, S, C, I, A"},
		{"empty metric", "CVSS:3.1/AV:N//AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", `malformed metric ""`},
		{"trailing slash", v31 + "/", `malformed metric ""`},
		{"wrong separator", "CVSS:3.1/AV=N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", `malformed metric "AV=N"`},
		{"metric from another version", v31 + "/AT:N", `CVSS 3.1 has no metric "AT"`},
		{"lower-case metric", "CVSS:3.1/av:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", `CVSS 3.1 has no metric "av"`},
		{"lower-case value", "CVSS:3.1/AV:n/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", `metric AV: value "n" is not one of N, A, L, P`},
		{"empty value", "CVSS:3.1/AV:/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", `metric AV: value ""`},
		{"Not Defined base metric", "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", `metric AV: value "X"`},
		{"repeated metric", v31 + "/AV:L", "metric AV appears more than once"},
		{"repeated optional metric", v31 + "/E:X/E:H", "metric E appears more than once"},
		{"v4.0 out of order", "CVSS:4.0/AC:L/AV:N/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "metric AV is out of order: CVSS 4.0 requires it before AC"},
		{"v4.0 optional out of order", strings.Replace(v4Sample, "/E:A", "", 1) + "/E:A", "metric E is out of order: CVSS 4.0 requires it before U"},
		{"v4.0 safety value on a base metric", strings.Replace(v4Sample, "SI:L", "SI:S", 1), `metric SI: value "S"`},
		{"v4.0 urgency in lower case", strings.Replace(v4Sample, "U:Red", "U:red", 1), `metric U: value "red" is not one of X, Clear, Green, Amber, Red`},
		{"v4.0 base metric missing", strings.Replace(v4Sample, "/AT:P", "", 1), "missing base metric AT"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			v, err := cvss.Parse(tc.in)
			if err == nil {
				t.Fatalf("parsed as %s, want an error", v)
			}
			if !errors.Is(err, cvss.ErrInvalid) {
				t.Errorf("error %v does not wrap ErrInvalid", err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q\ndoes not mention %q", err, tc.want)
			}
		})
	}
}

func TestMetric(t *testing.T) {
	v := mustParse(t, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N/E:P/RL:X")
	for name, want := range map[string]string{
		"AV":  "N",
		"S":   "C",
		"I":   "L",
		"E":   "P",
		"RL":  "X", // written as Not Defined
		"RC":  "X", // omitted
		"MAV": "X",
		"AT":  "", // a v4.0 metric
		"av":  "",
	} {
		if got := v.Metric(name); got != want {
			t.Errorf("Metric(%q) = %q, want %q", name, got, want)
		}
	}

	v4 := mustParse(t, v4Sample)
	for name, want := range map[string]string{"VC": "H", "SC": "L", "U": "Red", "MSI": "X", "S": "P", "C": ""} {
		if got := v4.Metric(name); got != want {
			t.Errorf("v4.0 Metric(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestZeroVector(t *testing.T) {
	var v cvss.Vector
	if v.Version() != "" || v.String() != "" || v.Metric("AV") != "" {
		t.Errorf("zero Vector: version %q, string %q, AV %q; want all empty", v.Version(), v.String(), v.Metric("AV"))
	}
	if _, ok := v.BaseScore(); ok {
		t.Error("zero Vector has a base score")
	}
}

func TestEquivalentVectorsRenderTheSame(t *testing.T) {
	a := mustParse(t, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
	b := mustParse(t, "CVSS:3.1/A:H/I:H/C:H/S:U/UI:N/PR:N/AC:L/AV:N/E:X/MAV:X")
	if a.String() != b.String() {
		t.Errorf("%s and %s mean the same but render differently", a, b)
	}
}
