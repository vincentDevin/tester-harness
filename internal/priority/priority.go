// Package priority decides how urgently a finding needs action in the
// environment it was found in: Act, Attend or Track. A decision is a lookup in
// a versioned decision table over four SSVC-style inputs (exploitation,
// automatable, technical impact, asset value), not a weighted score, so every
// outcome names the table row that produced it. Priority sits beside a
// finding's severity and never replaces it.
package priority

import (
	"fmt"
	"slices"
	"strings"
)

// Unknown is the value of an input whose signal is absent or unreadable. It is
// an untyped constant, so it is a valid value of every input type.
const Unknown = "unknown"

// Exploitation is the evidence that the weakness can be or is being exploited.
type Exploitation string

// Exploitation values, lowest first.
const (
	ExploitationNone   Exploitation = "none"   // no known exploit
	ExploitationPoC    Exploitation = "poc"    // a working proof of concept exists
	ExploitationProven Exploitation = "proven" // exploited against this asset by the engagement
	ExploitationActive Exploitation = "active" // exploited in the wild
)

// Automatable says whether an attacker can exploit the weakness reliably and
// at scale, without per-target human steps.
type Automatable string

// Automatable values, lowest first.
const (
	AutomatableNo  Automatable = "no"
	AutomatableYes Automatable = "yes"
)

// Impact is the technical impact of a successful exploit on the affected
// component.
type Impact string

// Impact values, lowest first.
const (
	ImpactPartial Impact = "partial" // limited control or disclosure
	ImpactTotal   Impact = "total"   // full control of the component or its data
)

// Asset is what the affected asset is worth to its owner: the cost of its
// compromise in money, service reliability or data integrity.
type Asset string

// Asset values, lowest first.
const (
	AssetLow      Asset = "low"
	AssetNormal   Asset = "normal"
	AssetHigh     Asset = "high"
	AssetCritical Asset = "critical" // what the owner calls a crown jewel
)

// Outcome is how soon a finding needs action.
type Outcome string

// Outcomes, lowest first.
const (
	OutcomeTrack  Outcome = "track"  // remediate in the normal cycle; reassess if signals change
	OutcomeAttend Outcome = "attend" // remediate ahead of the normal cycle; escalate
	OutcomeAct    Outcome = "act"    // remediate now
)

var (
	exploitationValues = []Exploitation{ExploitationNone, ExploitationPoC, ExploitationProven, ExploitationActive}
	automatableValues  = []Automatable{AutomatableNo, AutomatableYes}
	impactValues       = []Impact{ImpactPartial, ImpactTotal}
	assetValues        = []Asset{AssetLow, AssetNormal, AssetHigh, AssetCritical}
	outcomeValues      = []Outcome{OutcomeTrack, OutcomeAttend, OutcomeAct}
)

// dimensions names the inputs in tuple order.
var dimensions = [...]string{"exploitation", "automatable", "impact", "asset"}

// Rank orders outcomes for sorting: Track 1, Attend 2, Act 3. An invalid
// outcome ranks 0.
func (o Outcome) Rank() int { return slices.Index(outcomeValues, o) + 1 }

// Inputs is the tuple a decision is made from. An empty or unrecognised value
// reads as Unknown.
type Inputs struct {
	Exploitation Exploitation `json:"exploitation"`
	Automatable  Automatable  `json:"automatable"`
	Impact       Impact       `json:"impact"`
	Asset        Asset        `json:"asset"`
}

// String renders the tuple as exploitation/automatable/impact/asset, for
// example "poc/no/total/high".
func (in Inputs) String() string {
	c := in.cells()
	return strings.Join(c[:], "/")
}

func (in Inputs) cells() [len(dimensions)]string {
	return [...]string{string(in.Exploitation), string(in.Automatable), string(in.Impact), string(in.Asset)}
}

// ParseInputs is the inverse of String for a fully-known tuple: it parses
// "exploitation/automatable/impact/asset" (for example "poc/no/total/high")
// back into Inputs. Every field must be a known value, so a persisted tuple or
// rule round-trips exactly and a malformed one is an error, not a silent
// Unknown.
func ParseInputs(s string) (Inputs, error) {
	cells := strings.Split(s, "/")
	if len(cells) != len(dimensions) {
		return Inputs{}, fmt.Errorf("priority: input tuple %q has %d fields, want %d (%s)", s, len(cells), len(dimensions), strings.Join(dimensions[:], "/"))
	}
	in := Inputs{
		Exploitation: Exploitation(cells[0]),
		Automatable:  Automatable(cells[1]),
		Impact:       Impact(cells[2]),
		Asset:        Asset(cells[3]),
	}
	if !in.known() {
		return Inputs{}, fmt.Errorf("priority: input tuple %q is not a combination of known values", s)
	}
	return in, nil
}

// normalize maps every empty or unrecognised value to Unknown.
func (in Inputs) normalize() Inputs {
	return Inputs{
		Exploitation: orUnknown(in.Exploitation, exploitationValues),
		Automatable:  orUnknown(in.Automatable, automatableValues),
		Impact:       orUnknown(in.Impact, impactValues),
		Asset:        orUnknown(in.Asset, assetValues),
	}
}

// known reports whether every value in in is a known value, not Unknown.
func (in Inputs) known() bool {
	return slices.Contains(exploitationValues, in.Exploitation) &&
		slices.Contains(automatableValues, in.Automatable) &&
		slices.Contains(impactValues, in.Impact) &&
		slices.Contains(assetValues, in.Asset)
}

// resolve replaces each Unknown in in with the matching value of reading.
func (in Inputs) resolve(reading Inputs) Inputs {
	if in.Exploitation == Unknown {
		in.Exploitation = reading.Exploitation
	}
	if in.Automatable == Unknown {
		in.Automatable = reading.Automatable
	}
	if in.Impact == Unknown {
		in.Impact = reading.Impact
	}
	if in.Asset == Unknown {
		in.Asset = reading.Asset
	}
	return in
}

// raised returns the tuples one step above in, one per dimension that has a
// higher value.
func (in Inputs) raised() []Inputs {
	var out []Inputs
	if v, ok := next(in.Exploitation, exploitationValues); ok {
		r := in
		r.Exploitation = v
		out = append(out, r)
	}
	if v, ok := next(in.Automatable, automatableValues); ok {
		r := in
		r.Automatable = v
		out = append(out, r)
	}
	if v, ok := next(in.Impact, impactValues); ok {
		r := in
		r.Impact = v
		out = append(out, r)
	}
	if v, ok := next(in.Asset, assetValues); ok {
		r := in
		r.Asset = v
		out = append(out, r)
	}
	return out
}

func orUnknown[T ~string](v T, known []T) T {
	if slices.Contains(known, v) {
		return v
	}
	return Unknown
}

func next[T comparable](v T, values []T) (T, bool) {
	i := slices.Index(values, v)
	if i < 0 || i+1 == len(values) {
		return v, false
	}
	return values[i+1], true
}

// everyRow lists every combination of known values, in table order.
var everyRow = func() []Inputs {
	rows := make([]Inputs, 0, len(exploitationValues)*len(automatableValues)*len(impactValues)*len(assetValues))
	for _, e := range exploitationValues {
		for _, a := range automatableValues {
			for _, i := range impactValues {
				for _, s := range assetValues {
					rows = append(rows, Inputs{Exploitation: e, Automatable: a, Impact: i, Asset: s})
				}
			}
		}
	}
	return rows
}()

// Decision is the result of Decide, with everything needed to reproduce and
// explain it.
type Decision struct {
	Outcome Outcome `json:"outcome"`
	// Inputs is the tuple as given, with empty or unrecognised values read as
	// Unknown. Deciding it again yields this same Decision.
	Inputs Inputs `json:"inputs"`
	// Rule is the table row that fired: Inputs with each Unknown replaced by
	// the policy's reading of it.
	Rule Inputs `json:"rule"`
	// Policy is the ID of the policy that decided, as name@version.
	Policy string `json:"policy"`
}

// Explain states the decision in one line, naming every input and how each
// Unknown was read, for example "track (policy default@3): exploitation poc,
// automatable no, impact total, asset unknown (read as normal)".
func (d Decision) Explain() string {
	in, rule := d.Inputs.cells(), d.Rule.cells()
	parts := make([]string, len(dimensions))
	for i, dim := range dimensions {
		parts[i] = dim + " " + in[i]
		if in[i] != rule[i] {
			parts[i] += " (read as " + rule[i] + ")"
		}
	}
	return fmt.Sprintf("%s (policy %s): %s", d.Outcome, d.Policy, strings.Join(parts, ", "))
}
