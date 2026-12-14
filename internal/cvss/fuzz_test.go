package cvss_test

import (
	"errors"
	"testing"

	"tester-harness/internal/cvss"
)

// FuzzParse checks that any string is either refused with ErrInvalid or
// parses to a vector whose canonical form parses back to itself, with the
// same base score.
func FuzzParse(f *testing.F) {
	f.Add("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
	f.Add("CVSS:3.1/S:U/AV:N/AC:L/PR:H/UI:N/C:L/I:L/A:N/E:F/RL:X")
	f.Add("CVSS:3.0/AV:L/AC:H/PR:L/UI:R/S:C/C:L/I:N/A:H/E:P/RL:O/RC:R/CR:H/MS:U/MA:N")
	f.Add(v4Sample)
	f.Add("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/MSI:S")
	f.Add("CVSS:3.1/AV:N//AC:L")
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		v, err := cvss.Parse(s)
		if err != nil {
			if !errors.Is(err, cvss.ErrInvalid) {
				t.Fatalf("error %v does not wrap ErrInvalid", err)
			}
			return
		}
		again, err := cvss.Parse(v.String())
		if err != nil {
			t.Fatalf("canonical form %q of %q does not parse: %v", v.String(), s, err)
		}
		if again.String() != v.String() || again.Version() != v.Version() {
			t.Fatalf("%q canonicalizes to %q, which canonicalizes to %q", s, v.String(), again.String())
		}
		score, ok := v.BaseScore()
		if score2, ok2 := again.BaseScore(); score2 != score || ok2 != ok {
			t.Fatalf("%q scores %v (%t), its canonical form %v (%t)", s, score, ok, score2, ok2)
		}
		if ok && (score < 0 || score > 10) {
			t.Fatalf("%q: base score %v out of range", s, score)
		}
	})
}
