package selfdetect

import (
	"encoding/json"
	"slices"
	"testing"

	"tester-harness/internal/opsecprofile"
	"tester-harness/internal/sigma"
)

func webEvent(ua string) sigma.Event {
	return sigma.Event{
		LogSource: sigma.LogSource{Category: "webserver"},
		Fields:    map[string]string{"host": "app.example.com", "uri": "/admin", "user_agent": ua},
	}
}

func TestAssessReportsFootprintAndRules(t *testing.T) {
	events := []sigma.Event{webEvent("sqlmap/1.5"), webEvent("Mozilla/5.0")}
	rules := []Rule{{
		UID: "r-ua", Title: "scanner UA", Techniques: []string{"T1595"},
		Body: "logsource: {category: webserver}\ndetection: {sel: {user_agent|contains: sqlmap}, condition: sel}",
	}}
	signals := opsecprofile.All() // carries the tool-user-agent indicator

	// Posture off: the tool UA shows, and the public rule fires on the one event.
	rep := Assess(events, rules, signals, postureOf("off"))
	if len(rep.FootprintHits) != 1 || rep.FootprintHits[0].SignalID != "web-tool-user-agent" || rep.FootprintHits[0].Events != 1 {
		t.Fatalf("footprint hits = %+v", rep.FootprintHits)
	}
	if len(rep.RuleHits) != 1 || rep.RuleHits[0].RuleUID != "r-ua" || rep.RuleHits[0].Events != 1 {
		t.Fatalf("rule hits = %+v", rep.RuleHits)
	}
	if len(rep.SuppressedSignals) != 0 || rep.Notice == "" {
		t.Errorf("posture off should suppress nothing: %+v", rep)
	}

	// A UA-normalizing posture suppresses the tool-UA tell (reported, not a hit).
	norm := Assess(events, rules, signals, postureOf("stealth"))
	if slices.ContainsFunc(norm.FootprintHits, func(h FootprintHit) bool { return h.SignalID == "web-tool-user-agent" }) {
		t.Errorf("UA normalization should remove the tool-UA footprint hit: %+v", norm.FootprintHits)
	}
	if !slices.Contains(norm.SuppressedSignals, "web-tool-user-agent") {
		t.Errorf("UA normalization should report the tool-UA signal as suppressed: %+v", norm.SuppressedSignals)
	}

	// Deterministic: same inputs, byte-identical report.
	a, _ := json.Marshal(Assess(events, rules, signals, postureOf("off")))
	b, _ := json.Marshal(rep)
	if string(a) != string(b) {
		t.Errorf("Assess is not deterministic")
	}
}

func TestAssessEmptyEvidence(t *testing.T) {
	rep := Assess(nil, nil, opsecprofile.All(), postureOf("off"))
	if len(rep.FootprintHits) != 0 || len(rep.RuleHits) != 0 {
		t.Errorf("no evidence should yield no hits: %+v", rep)
	}
	// A malformed rule body is skipped, never fatal.
	rep = Assess([]sigma.Event{webEvent("sqlmap")}, []Rule{{UID: "bad", Body: "title: [unterminated"}}, nil, postureOf("off"))
	if len(rep.RuleHits) != 0 {
		t.Errorf("a malformed rule should be skipped: %+v", rep.RuleHits)
	}
}

func TestAssessSkipsBadInputs(t *testing.T) {
	// A signal whose indicator pattern is not valid RE2 is skipped, not fatal.
	badSig := opsecprofile.Signal{ID: "x", Indicators: []opsecprofile.Indicator{
		{Kind: opsecprofile.IndicatorHeader, Field: "host", Pattern: "(unterminated"},
	}}
	// A rule that parses but is outside the evaluable subset (a keyword-list
	// selection) fails Compile and is skipped.
	badRule := Rule{UID: "kw", Body: "logsource: {category: webserver}\ndetection: {sel: [foo, bar], condition: sel}"}
	rep := Assess([]sigma.Event{webEvent("sqlmap")}, []Rule{badRule}, []opsecprofile.Signal{badSig}, postureOf("off"))
	if len(rep.FootprintHits) != 0 || len(rep.RuleHits) != 0 {
		t.Errorf("bad inputs should be skipped, got %+v", rep)
	}
}

func TestAssessSortsDeterministically(t *testing.T) {
	// Two signals match and two rules fire, so the output is sorted by id.
	events := []sigma.Event{webEvent("sqlmap/1.5")} // user_agent=sqlmap, uri=/admin
	sigs := []opsecprofile.Signal{
		{ID: "b-sig", Indicators: []opsecprofile.Indicator{{Kind: opsecprofile.IndicatorHeader, Field: "user_agent", Pattern: "sqlmap"}}},
		{ID: "a-sig", Indicators: []opsecprofile.Indicator{{Kind: opsecprofile.IndicatorURIPath, Field: "uri", Pattern: "admin"}}},
	}
	rules := []Rule{
		{UID: "b-rule", Body: "logsource: {category: webserver}\ndetection: {sel: {user_agent|contains: sqlmap}, condition: sel}"},
		{UID: "a-rule", Body: "logsource: {category: webserver}\ndetection: {sel: {uri|contains: admin}, condition: sel}"},
	}
	rep := Assess(events, rules, sigs, postureOf("off"))
	if len(rep.FootprintHits) != 2 || rep.FootprintHits[0].SignalID != "a-sig" {
		t.Errorf("footprint hits not sorted: %+v", rep.FootprintHits)
	}
	if len(rep.RuleHits) != 2 || rep.RuleHits[0].RuleUID != "a-rule" {
		t.Errorf("rule hits not sorted: %+v", rep.RuleHits)
	}
}

func postureOf(name string) opsecprofile.Posture {
	p, _ := opsecprofile.PostureFor(name)
	return p
}
