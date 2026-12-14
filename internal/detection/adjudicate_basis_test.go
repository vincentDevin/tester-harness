package detection

import "testing"

// answered builds an answered, window-covering reply carrying the given alerts.
func answered(alerts ...Alert) Answer {
	q := query()
	return Answer{
		Status:      QueryAnswered,
		CoveredFrom: q.From,
		CoveredTo:   q.To,
		Alerts:      alerts,
	}
}

// TestVerdictBasisLadder pins rule-level matching: a marker match beats a
// technique match beats a bare time-and-host correlation, and the basis and the
// rule that fired are recorded.
func TestVerdictBasisLadder(t *testing.T) {
	for _, tc := range []struct {
		name      string
		alerts    []Alert
		verdict   string
		basis     string
		wantRule  string
		wantAlert string
	}{
		{
			name:    "marker match is an exact detection",
			alerts:  []Alert{{Ref: "a1", Exact: true, RuleID: "100", RuleName: "beacon callback"}},
			verdict: VerdictDetected, basis: BasisMarker, wantRule: "100", wantAlert: "a1",
		},
		{
			name:    "technique-annotated alert is a detection",
			alerts:  []Alert{{Ref: "a2", RuleID: "200", RuleName: "web exploit", Techniques: []string{"T1190"}}},
			verdict: VerdictDetected, basis: BasisTechnique, wantRule: "200", wantAlert: "a2",
		},
		{
			name:    "technique match is case-insensitive",
			alerts:  []Alert{{Ref: "a3", Techniques: []string{"t1190"}}},
			verdict: VerdictDetected, basis: BasisTechnique, wantAlert: "a3",
		},
		{
			name:    "an alert matching only on time and host is partial",
			alerts:  []Alert{{Ref: "a4", Techniques: []string{"T9999"}}},
			verdict: VerdictPartial, basis: BasisTimeAndHost, wantAlert: "a4",
		},
		{
			name:    "a marker alert outranks a technique alert",
			alerts:  []Alert{{Ref: "tech", Techniques: []string{"T1190"}}, {Ref: "mark", Exact: true, RuleID: "9"}},
			verdict: VerdictDetected, basis: BasisMarker, wantRule: "9", wantAlert: "mark",
		},
		{
			name:    "an alert with no reference cannot be cited",
			alerts:  []Alert{{Ref: "", Exact: true}},
			verdict: VerdictPartial, basis: BasisTimeAndHost,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := Adjudicate(query(), answered(tc.alerts...), nil)
			if res.Verdict != tc.verdict {
				t.Errorf("verdict = %q, want %q (%s)", res.Verdict, tc.verdict, res.Reason)
			}
			if res.MatchBasis != tc.basis {
				t.Errorf("basis = %q, want %q", res.MatchBasis, tc.basis)
			}
			if tc.wantRule != "" && res.RuleID != tc.wantRule {
				t.Errorf("rule id = %q, want %q", res.RuleID, tc.wantRule)
			}
			if tc.wantAlert != "" && res.AlertRef != tc.wantAlert {
				t.Errorf("alert ref = %q, want %q", res.AlertRef, tc.wantAlert)
			}
		})
	}
}

// TestNoAlertsHasNoBasis: a missed or unknown verdict rests on no alert, so it
// names no basis and no rule.
func TestNoAlertsHasNoBasis(t *testing.T) {
	missed := Adjudicate(query(), answered(), nil)
	if missed.Verdict != VerdictMissed || missed.MatchBasis != "" || missed.RuleID != "" {
		t.Errorf("missed = %+v, want missed with no basis/rule", missed)
	}
}
