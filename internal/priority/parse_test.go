package priority

import "testing"

func TestParseInputsRoundTrip(t *testing.T) {
	t.Parallel()
	// Every known tuple must survive String -> ParseInputs unchanged.
	for _, want := range everyRow {
		got, err := ParseInputs(want.String())
		if err != nil {
			t.Fatalf("ParseInputs(%q): %v", want.String(), err)
		}
		if got != want {
			t.Errorf("ParseInputs(%q) = %+v, want %+v", want.String(), got, want)
		}
	}
}

func TestParseInputsRejectsMalformed(t *testing.T) {
	t.Parallel()
	for _, s := range []string{
		"",
		"poc/no/total",            // too few fields
		"poc/no/total/high/extra", // too many fields
		"bogus/no/total/high",     // unknown exploitation
		"poc/maybe/total/high",    // unknown automatable
		"poc/no/total/unknown",    // the Unknown sentinel is not a known asset
	} {
		if _, err := ParseInputs(s); err == nil {
			t.Errorf("ParseInputs(%q) = nil error, want an error", s)
		}
	}
}
