package postgres

import (
	"slices"
	"testing"
)

func TestFindingCVEs(t *testing.T) {
	t.Parallel()

	f := Finding{
		Title:    "RCE via CVE-2021-41773 and cve-2021-42013",
		Evidence: map[string]any{"note": "also CVE-2014-6271", "ref": "see CVE-2021-41773 again"},
	}
	// Distinct, upper-cased, in order of first appearance across the title then
	// the evidence (json.Marshal orders map keys, so "note" precedes "ref").
	want := []string{"CVE-2021-41773", "CVE-2021-42013", "CVE-2014-6271"}
	if got := FindingCVEs(f); !slices.Equal(got, want) {
		t.Errorf("FindingCVEs = %v, want %v", got, want)
	}

	if got := FindingCVEs(Finding{Title: "no identifiers here"}); len(got) != 0 {
		t.Errorf("FindingCVEs with none = %v, want empty", got)
	}
}
