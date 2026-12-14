package assets

import (
	"strings"
	"testing"

	"tester-harness/internal/sandbox"
)

func TestClassValidate(t *testing.T) {
	t.Parallel()
	ok := Class{Match: sandbox.Targets{Hostnames: []string{"db.example.com"}}, Criticality: CrownJewel, DataClasses: []string{"pii", "pci"}}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	for want, c := range map[string]Class{
		"criticality":  {Match: ok.Match, Criticality: "vital"},
		"data class":   {Match: ok.Match, Criticality: High, DataClasses: []string{"secret"}},
		"names no":     {Criticality: High},
		"invalid CIDR": {Match: sandbox.Targets{CIDRs: []string{"10.0.0.0/33"}}, Criticality: Low},
	} {
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Validate(%+v) = %v, want %q", c, err, want)
		}
	}
	if Criticality("").Rank() != 0 || CrownJewel.Rank() <= High.Rank() || Normal.Rank() <= Low.Rank() {
		t.Error("criticality ranks are out of order")
	}
}
