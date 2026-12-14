package priority_test

import (
	"testing"
	"time"

	"tester-harness/internal/priority"
)

func TestExploitationPolicyEPSSPromotes(t *testing.T) {
	p := priority.Default().Exploitation()
	if p.EPSSScore != 0.10 || p.EPSSPercentile != 0.90 || p.EPSSMaxAgeDays != 2 || p.KEVMaxAgeDays != 7 {
		t.Fatalf("built-in exploitation policy = %+v", p)
	}
	tests := []struct {
		score, percentile float64
		want              bool
	}{
		{0.09, 0.89, false},
		{0.10, 0.00, true},
		{0.00, 0.90, true},
		{0.42, 0.50, true},
	}
	for _, tc := range tests {
		if got := p.EPSSPromotes(tc.score, tc.percentile); got != tc.want {
			t.Errorf("EPSSPromotes(%g, %g) = %v, want %v", tc.score, tc.percentile, got, tc.want)
		}
	}
}

func TestAssessWithUsesTheGivenPolicy(t *testing.T) {
	s := priority.Signals{EPSS: []priority.EPSPScore{{CVE: "CVE-2026-9004", Score: 0.30, Percentile: 0.50}}}
	if a := priority.Assess(s); a.Inputs.Exploitation != priority.ExploitationPoC {
		t.Errorf("default policy read %q, want poc", a.Inputs.Exploitation)
	}
	if a := priority.AssessWith(s, nil); a.Inputs.Exploitation != priority.ExploitationPoC {
		t.Errorf("nil policy read %q, want the built-in poc", a.Inputs.Exploitation)
	}
	if a := priority.AssessWith(s, priority.Default()); a.Inputs.Exploitation != priority.ExploitationPoC {
		t.Errorf("explicit policy read %q, want poc", a.Inputs.Exploitation)
	}
}

func TestProvenanceSignatureIsStable(t *testing.T) {
	one := priority.Provenance{
		KEV: []priority.KnownExploited{
			{CVE: "CVE-2026-9002", Added: "2026-03-01", AsOf: "2026-12-13"},
			{CVE: "CVE-2026-9001", Added: "2026-02-01", AsOf: "2026-12-13"},
		},
		EPSS:     &priority.EPSPScore{CVE: "CVE-2026-9003", Score: 0.42, Percentile: 0.97, AsOf: "2026-12-13"},
		KEVAsOf:  "2026-12-13",
		EPSSAsOf: "2026-12-13",
	}
	reordered := one
	reordered.KEV = []priority.KnownExploited{one.KEV[1], one.KEV[0]}
	if one.Signature() != reordered.Signature() {
		t.Error("KEV order changed the signature")
	}
	if one.Signature() == "" {
		t.Error("a signature is empty")
	}
	changed := one
	changed.EPSS = &priority.EPSPScore{CVE: "CVE-2026-9003", Score: 0.43, Percentile: 0.97, AsOf: "2026-12-13"}
	if changed.Signature() == one.Signature() {
		t.Error("a changed EPSS score left the signature unchanged")
	}
	refreshed := one
	refreshed.KEVAsOf = "2026-12-14"
	if refreshed.Signature() == one.Signature() {
		t.Error("a changed KEV snapshot date left the signature unchanged")
	}

	// An empty provenance has a stable signature of its own.
	var empty priority.Provenance
	if empty.Signature() == "" || empty.Signature() != (priority.Provenance{}).Signature() {
		t.Error("empty provenance has no stable signature")
	}
}

func TestProvenanceStale(t *testing.T) {
	p := priority.Default().Exploitation()
	now := time.Date(2026, 12, 14, 12, 30, 0, 0, time.UTC)
	tests := []struct {
		name      string
		pv        priority.Provenance
		kevAge    int
		kevStale  bool
		epssAge   int
		epssStale bool
	}{
		{
			name: "today is fresh",
			pv:   priority.Provenance{KEVAsOf: "2026-12-14", EPSSAsOf: "2026-12-14"},
		},
		{
			name:    "at the maximum age is fresh",
			pv:      priority.Provenance{KEVAsOf: "2026-12-07", EPSSAsOf: "2026-12-12"},
			kevAge:  7,
			epssAge: 2,
		},
		{
			name:      "one day past the maximum age is stale",
			pv:        priority.Provenance{KEVAsOf: "2026-12-06", EPSSAsOf: "2026-12-11"},
			kevAge:    8,
			kevStale:  true,
			epssAge:   3,
			epssStale: true,
		},
		{
			name: "missing dates are not stale",
			pv:   priority.Provenance{},
		},
		{
			name: "unparseable dates are not stale",
			pv:   priority.Provenance{KEVAsOf: "yesterday", EPSSAsOf: "2026-13-01"},
		},
		{
			name:    "a future date has age zero",
			pv:      priority.Provenance{KEVAsOf: "2027-01-01", EPSSAsOf: "2027-01-01"},
			epssAge: 0,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.pv.Stale(now, p)
			if got.KEV != tc.kevStale || got.KEVAgeDays != tc.kevAge ||
				got.EPSS != tc.epssStale || got.EPSSAgeDays != tc.epssAge {
				t.Errorf("Stale = %+v, want kev(%d,%v) epss(%d,%v)", got, tc.kevAge, tc.kevStale, tc.epssAge, tc.epssStale)
			}
		})
	}
}

func TestAssessRecordsProvenance(t *testing.T) {
	a := priority.Assess(priority.Signals{
		KnownExploited: []priority.KnownExploited{{CVE: "CVE-2026-9001", Added: "2026-02-01", AsOf: "2026-12-13"}},
		EPSS:           []priority.EPSPScore{{CVE: "CVE-2026-9001", Score: 0.42, Percentile: 0.97, AsOf: "2026-12-13"}},
		KEVAsOf:        "2026-12-13",
		EPSSAsOf:       "2026-12-13",
	})
	if len(a.Provenance.KEV) != 1 || a.Provenance.KEV[0].CVE != "CVE-2026-9001" ||
		a.Provenance.EPSS == nil || a.Provenance.EPSS.Score != 0.42 ||
		a.Provenance.KEVAsOf != "2026-12-13" || a.Provenance.EPSSAsOf != "2026-12-13" {
		t.Errorf("provenance = %+v", a.Provenance)
	}
}
