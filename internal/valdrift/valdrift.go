// Package valdrift compares two continuous-validation runs of the same job and
// reports how each (technique, box) pair's detection changed. It is a pure
// function over recorded verdicts: no I/O, no clock, deterministic.
//
// The point of the comparison is to surface a detection that used to fire and
// now does not — a regression — while never crying wolf when the source simply
// could not answer this time.
package valdrift

import "sort"

// Verdict is a pair's adjudicated outcome. unknown means the detection source
// could not answer (unreachable); error means the validation step itself
// failed. Neither is ever counted as a regression.
type Verdict string

const (
	// Detected means the validation was observed as detected.
	Detected Verdict = "detected"
	// Missed means the validation was not detected.
	Missed Verdict = "missed"
	// Unknown means the validation source could not answer.
	Unknown Verdict = "unknown"
	// Errored means the validation step itself failed.
	Errored Verdict = "error"
)

// Result is one pair's outcome in a run.
type Result struct {
	TechniqueID string
	Box         string
	ATTCK       string
	Verdict     Verdict
	LatencyMS   int64
}

// Change classifies how a pair moved between the previous run and this one.
type Change string

const (
	// Regression means it detected before and does not now — the alertable case.
	Regression Change = "regression"
	// Improvement means it did not detect before and does now.
	Improvement Change = "improvement"
	// Slower means still detected, but latency rose beyond the threshold.
	Slower Change = "slower"
	// NewBaseline means a pair not present in the previous run.
	NewBaseline Change = "new_baseline"
	// NotAssessable means the source could not answer this run (unknown/error),
	// so the pair is not judged and never a regression.
	NotAssessable Change = "not_assessable"
	// Unchanged means no material change.
	Unchanged Change = "unchanged"
)

// Drift is one pair's change between runs.
type Drift struct {
	TechniqueID string  `json:"technique_id"`
	Box         string  `json:"box"`
	ATTCK       string  `json:"attck_technique_id,omitempty"`
	Previous    Verdict `json:"previous"`
	Current     Verdict `json:"current"`
	Change      Change  `json:"change"`
	// LatencyDeltaMS is set for a Slower change: current minus previous latency.
	LatencyDeltaMS int64 `json:"latency_delta_ms,omitempty"`
}

// Compare reports the drift of current against previous, one Drift per pair in
// current, ordered by (technique, box). A pair whose current verdict is unknown
// or error is NotAssessable. slowerThresholdMS is the latency rise (current over
// previous) that turns a still-detected pair into Slower; a non-positive
// threshold disables the Slower classification.
func Compare(previous, current []Result, slowerThresholdMS int64) []Drift {
	prev := make(map[string]Result, len(previous))
	for _, r := range previous {
		prev[key(r)] = r
	}
	out := make([]Drift, 0, len(current))
	for _, c := range current {
		d := Drift{TechniqueID: c.TechniqueID, Box: c.Box, ATTCK: c.ATTCK, Current: c.Verdict}
		p, hadPrev := prev[key(c)]
		if hadPrev {
			d.Previous = p.Verdict
		}
		switch {
		case c.Verdict == Unknown || c.Verdict == Errored:
			d.Change = NotAssessable
		case !hadPrev:
			d.Change = NewBaseline
		case p.Verdict == Detected && c.Verdict == Missed:
			d.Change = Regression
		case p.Verdict == Missed && c.Verdict == Detected:
			d.Change = Improvement
		case p.Verdict == Detected && c.Verdict == Detected &&
			slowerThresholdMS > 0 && c.LatencyMS-p.LatencyMS >= slowerThresholdMS:
			d.Change = Slower
			d.LatencyDeltaMS = c.LatencyMS - p.LatencyMS
		default:
			d.Change = Unchanged
		}
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].TechniqueID != out[j].TechniqueID {
			return out[i].TechniqueID < out[j].TechniqueID
		}
		return out[i].Box < out[j].Box
	})
	return out
}

// Regressions returns only the regressed pairs — the ones worth alerting on.
func Regressions(drifts []Drift) []Drift {
	var out []Drift
	for _, d := range drifts {
		if d.Change == Regression {
			out = append(out, d)
		}
	}
	return out
}

func key(r Result) string { return r.TechniqueID + "\x00" + r.Box }
