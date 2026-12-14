// Package selfdetect assesses, for a finished engagement, how detectable the
// harness's own activity was: which public detection rules its recorded traffic
// would trip, and which of its own footprint indicators appear in that traffic.
// Assess is pure and deterministic — the same evidence, rules, signals and
// posture always yield the same report — and it never evades anything; it only
// reports, so the operator decides what to do.
package selfdetect

import (
	"regexp"
	"sort"

	"tester-harness/internal/opsecprofile"
	"tester-harness/internal/sigma"
)

// Notice states the determinism and the no-evasion stance.
const Notice = "This self-detectability report is derived from the engagement's own recorded evidence, " +
	"the imported detection rules and the harness's declared footprint. No language model produced it, " +
	"and the same inputs always yield the same report. It is a report, never automatic evasion: the " +
	"operator decides what to change."

// Rule is a detection rule to evaluate against the evidence (a Sigma rule body
// and the identity to report it by).
type Rule struct {
	UID        string
	Title      string
	Techniques []string
	Body       string
}

// RuleHit is a public rule the recorded activity would have tripped.
type RuleHit struct {
	RuleUID    string   `json:"rule_uid"`
	Title      string   `json:"title,omitempty"`
	Techniques []string `json:"techniques,omitempty"`
	Events     int      `json:"events"`
}

// FootprintHit is one of the harness's own indicators found in the evidence.
type FootprintHit struct {
	SignalID string `json:"signal_id"`
	Kind     string `json:"kind"`
	Field    string `json:"field"`
	Events   int    `json:"events"`
}

// Report is the self-detectability assessment.
type Report struct {
	Posture string `json:"posture,omitempty"`
	// FootprintHits are the harness's own indicators present in the evidence.
	FootprintHits []FootprintHit `json:"footprint_hits"`
	// SuppressedSignals are signal ids the active posture neutralises, so they
	// would otherwise show (e.g. the tool user agent under UA normalization).
	SuppressedSignals []string `json:"suppressed_signals"`
	// RuleHits are the public rules the activity would have tripped.
	RuleHits []RuleHit `json:"rule_hits"`
	Notice   string    `json:"notice"`
}

// Assess reports how detectable the recorded activity was.
func Assess(events []sigma.Event, rules []Rule, signals []opsecprofile.Signal, posture opsecprofile.Posture) Report {
	rep := Report{
		Posture:           posture.Name,
		FootprintHits:     []FootprintHit{},
		SuppressedSignals: []string{},
		RuleHits:          []RuleHit{},
		Notice:            Notice,
	}

	for _, s := range signals {
		for _, ind := range s.Indicators {
			// A posture that normalizes the user agent removes that tell before
			// it reaches the wire, so report it as suppressed rather than a hit.
			if ind.Kind == opsecprofile.IndicatorUserAgent && posture.NormalizeUA {
				rep.SuppressedSignals = append(rep.SuppressedSignals, s.ID)
				continue
			}
			if ind.Pattern == "" || ind.Field == "" {
				continue // behavioural (timing) indicators are not field-matched here
			}
			re, err := regexp.Compile(ind.Pattern)
			if err != nil {
				continue
			}
			n := 0
			for _, ev := range events {
				if v, ok := ev.Fields[ind.Field]; ok && re.MatchString(v) {
					n++
				}
			}
			if n > 0 {
				rep.FootprintHits = append(rep.FootprintHits, FootprintHit{SignalID: s.ID, Kind: ind.Kind, Field: ind.Field, Events: n})
			}
		}
	}

	for _, r := range rules {
		parsed, err := sigma.Parse([]byte(r.Body))
		if err != nil {
			continue
		}
		compiled, err := sigma.Compile(parsed)
		if err != nil {
			continue
		}
		n := 0
		for _, ev := range events {
			if ok, _ := compiled.Match(ev); ok {
				n++
			}
		}
		if n > 0 {
			rep.RuleHits = append(rep.RuleHits, RuleHit{RuleUID: r.UID, Title: r.Title, Techniques: r.Techniques, Events: n})
		}
	}

	sort.Strings(rep.SuppressedSignals)
	sort.Slice(rep.FootprintHits, func(i, j int) bool { return rep.FootprintHits[i].SignalID < rep.FootprintHits[j].SignalID })
	sort.Slice(rep.RuleHits, func(i, j int) bool { return rep.RuleHits[i].RuleUID < rep.RuleHits[j].RuleUID })
	return rep
}
