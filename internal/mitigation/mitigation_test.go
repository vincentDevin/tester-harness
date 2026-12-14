package mitigation

import (
	"strings"
	"testing"
	"time"
)

// TestDetectionGate pins gate 1: only a detected adjudication with a marker or
// technique basis passes; a missing verdict is pending, anything else fails.
func TestDetectionGate(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	for name, tc := range map[string]struct {
		kind  string
		rule  int64
		fact  DetectionFact
		want  string
		ref   string
		empty bool
	}{
		"not applicable without a rule":   {KindRemediation, 0, DetectionFact{}, GateNotApplicable, "", true},
		"remediation never has gate 1":    {KindRemediation, 9, DetectionFact{Found: true, Verdict: "detected", Basis: "marker"}, GateNotApplicable, "", true},
		"pending without an adjudication": {KindDetection, 9, DetectionFact{}, GatePending, "", false},
		"marker basis passes":             {KindDetection, 9, DetectionFact{Found: true, ResultID: 3, Verdict: "detected", Basis: "marker", At: at}, GatePassed, "detection_result:3", false},
		"technique basis passes":          {KindBoth, 9, DetectionFact{Found: true, ResultID: 4, Verdict: "detected", Basis: "technique", At: at}, GatePassed, "detection_result:4", false},
		"a miss fails":                    {KindDetection, 9, DetectionFact{Found: true, ResultID: 5, Verdict: "missed"}, GateFailed, "detection_result:5", false},
		"partial fails":                   {KindDetection, 9, DetectionFact{Found: true, ResultID: 6, Verdict: "partial", Basis: "time_and_host"}, GateFailed, "detection_result:6", false},
		"time and host alone fails":       {KindDetection, 9, DetectionFact{Found: true, ResultID: 7, Verdict: "detected", Basis: "time_and_host"}, GateFailed, "detection_result:7", false},
	} {
		t.Run(name, func(t *testing.T) {
			g := DetectionGate(tc.kind, tc.rule, tc.fact)
			if g.State != tc.want {
				t.Fatalf("state = %q, want %q (%s)", g.State, tc.want, g.Detail)
			}
			if g.Ref != tc.ref {
				t.Errorf("ref = %q, want %q", g.Ref, tc.ref)
			}
			if g.Detail == "" {
				t.Error("a gate state must explain itself")
			}
			if tc.fact.Found && !tc.fact.At.IsZero() && (g.At == nil || !g.At.Equal(tc.fact.At)) {
				t.Errorf("at = %v, want %v", g.At, tc.fact.At)
			}
		})
	}
}

// TestRemediationGate pins gate 2: fixed passes, still vulnerable or regressed
// fails, and an inconclusive check is pending rather than a pass.
func TestRemediationGate(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 14, 11, 0, 0, 0, time.UTC)
	for name, tc := range map[string]struct {
		kind string
		text string
		fact RetestFact
		want string
	}{
		"not applicable without a text":    {KindDetection, "", RetestFact{}, GateNotApplicable},
		"detection never has gate 2":       {KindDetection, "fix it", RetestFact{Found: true, Outcome: "fixed"}, GateNotApplicable},
		"pending without a retest":         {KindRemediation, "fix it", RetestFact{}, GatePending},
		"fixed passes":                     {KindRemediation, "fix it", RetestFact{Found: true, RunID: 8, Outcome: "fixed", At: at}, GatePassed},
		"still vulnerable fails":           {KindBoth, "fix it", RetestFact{Found: true, RunID: 9, Outcome: "still_vulnerable"}, GateFailed},
		"regressed fails":                  {KindRemediation, "fix it", RetestFact{Found: true, RunID: 10, Outcome: "regressed"}, GateFailed},
		"an inconclusive check is pending": {KindRemediation, "fix it", RetestFact{Found: true, RunID: 11, Outcome: "inconclusive"}, GatePending},
		"a refused check is pending":       {KindRemediation, "fix it", RetestFact{Found: true, RunID: 12, Outcome: "refused"}, GatePending},
	} {
		t.Run(name, func(t *testing.T) {
			g := RemediationGate(tc.kind, tc.text, tc.fact)
			if g.State != tc.want {
				t.Fatalf("state = %q, want %q (%s)", g.State, tc.want, g.Detail)
			}
			if g.Detail == "" {
				t.Error("a gate state must explain itself")
			}
			if tc.fact.RunID != 0 && g.Ref != "retest_run:"+itoa(tc.fact.RunID) {
				t.Errorf("ref = %q, want the run id", g.Ref)
			}
		})
	}
}

func itoa(v int64) string {
	if v == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}

// TestStatus pins the derivation: any failed gate rejects, all applicable
// gates passing validates, and anything else is still a candidate.
func TestStatus(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		g1, g2 Gate
		want   string
	}{
		"nothing applicable":             {Gate{State: GateNotApplicable}, Gate{State: GateNotApplicable}, StatusCandidate},
		"one pending":                    {Gate{State: GatePassed}, Gate{State: GatePending}, StatusCandidate},
		"one failed":                     {Gate{State: GatePassed}, Gate{State: GateFailed}, StatusRejected},
		"failed dominates":               {Gate{State: GateFailed}, Gate{State: GatePending}, StatusRejected},
		"all applicable passed":          {Gate{State: GatePassed}, Gate{State: GatePassed}, StatusValidated},
		"one passes, one not applicable": {Gate{State: GatePassed}, Gate{State: GateNotApplicable}, StatusValidated},
	} {
		t.Run(name, func(t *testing.T) {
			if got := Status(tc.g1, tc.g2); got != tc.want {
				t.Errorf("status = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestRemediation pins the deterministic template: exact CWE, class substring
// and the generic fallback, each labelled with what chose it.
func TestRemediation(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		subject Subject
		wantSrc string
		want    string
	}{
		"cwe exact":        {Subject{CWE: "cwe-89"}, "cwe:CWE-89", "parameterized"},
		"class substring":  {Subject{Class: "Blind SQL Injection"}, "class:sql injection", "parameterized"},
		"class underscore": {Subject{Class: "resource_exhaustion"}, "class:resource exhaustion", "concurrent streams"},
		"generic by class": {Subject{Class: "weird weakness"}, "generic", "weird weakness"},
		"generic by cwe":   {Subject{CWE: "CWE-9999"}, "generic", "CWE-9999"},
		"generic blind":    {Subject{}, "generic", "the reported weakness"},
	} {
		t.Run(name, func(t *testing.T) {
			text, src := Remediation(tc.subject)
			if src != tc.wantSrc {
				t.Errorf("source = %q, want %q", src, tc.wantSrc)
			}
			if !strings.Contains(strings.ToLower(text), strings.ToLower(tc.want)) {
				t.Errorf("text = %q, want it to mention %q", text, tc.want)
			}
			if text != mustRemediation(t, tc.subject) {
				t.Error("remediation is not deterministic")
			}
		})
	}
}

func mustRemediation(t *testing.T, s Subject) string {
	t.Helper()
	text, _ := Remediation(s)
	return text
}
