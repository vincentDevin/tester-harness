package postgres

import (
	"strings"
	"testing"

	"tester-harness/internal/priority"
)

func TestFindingPriorityRecordDecision(t *testing.T) {
	t.Parallel()

	rec := FindingPriorityRecord{
		Outcome: priority.OutcomeAct,
		Inputs: priority.Inputs{
			Exploitation: priority.ExploitationProven,
			Automatable:  priority.AutomatableNo,
			Impact:       priority.ImpactTotal,
			Asset:        priority.Unknown,
		},
		MatchedRule:   "proven/no/total/normal",
		PolicyVersion: "default@1",
	}

	d := rec.Decision()
	if d.Outcome != priority.OutcomeAct {
		t.Errorf("outcome = %q, want act", d.Outcome)
	}
	// The rule is parsed back from the stored string, so Explain can show how
	// an Unknown input was read.
	if d.Rule.Asset != priority.AssetNormal {
		t.Errorf("reconstructed rule asset = %q, want normal", d.Rule.Asset)
	}
	if ex := d.Explain(); !strings.Contains(ex, "asset unknown (read as normal)") {
		t.Errorf("Explain = %q, want it to show the asset was read as normal", ex)
	}

	// A malformed stored rule must not break rendering: Rule falls back to the
	// inputs rather than erroring.
	rec.MatchedRule = "not a tuple"
	if got := rec.Decision().Rule; got != rec.Inputs {
		t.Errorf("malformed matched_rule: rule = %+v, want fallback to inputs %+v", got, rec.Inputs)
	}
}
