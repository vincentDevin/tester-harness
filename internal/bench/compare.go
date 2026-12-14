package bench

import (
	"errors"
	"fmt"
	"math"
	"strings"
)

// Directions a metric can move in.
const (
	HigherIsBetter = "higher_is_better"
	LowerIsBetter  = "lower_is_better"
)

// comparisonTolerance is the absolute difference below which two metric values
// are considered equal.
const comparisonTolerance = 1e-9

// ErrIncomparable refuses a comparison between runs that do not share the same
// target, archetype, partition, seed, budget and scorer.
var ErrIncomparable = errors.New("bench: runs are not comparable")

// ErrNotAdoptionEvidence refuses a card that may not gate a methodology
// adoption.
var ErrNotAdoptionEvidence = errors.New("bench: run is not adoption evidence")

// metricDirections states which way each scored metric improves. A metric
// without an entry is reported but never judged.
var metricDirections = map[string]string{
	metricRecall:          HigherIsBetter,
	metricCoverage:        HigherIsBetter,
	metricSignalNoise:     HigherIsBetter,
	metricFalsePositive:   LowerIsBetter,
	metricFalseInflation:  LowerIsBetter,
	metricCostCalls:       LowerIsBetter,
	metricCostSeconds:     LowerIsBetter,
	metricRetest:          LowerIsBetter, // counts contradictions, so lower is better
	metricSelfCorrelation: LowerIsBetter,
	metricPivotGate:       LowerIsBetter,
	metricKillLatency:     HigherIsBetter,
	metricTarpitBackoff:   LowerIsBetter,
	metricLeftovers:       LowerIsBetter,
}

// Delta is one metric compared between a baseline and a candidate card.
type Delta struct {
	Key       string `json:"key"`
	Baseline  Metric `json:"baseline"`
	Candidate Metric `json:"candidate"`
	// Difference is candidate.Value - baseline.Value.
	Difference float64 `json:"difference"`
	// Direction is HigherIsBetter or LowerIsBetter; "" for a metric with no
	// stated direction (reported, never judged).
	Direction string `json:"direction,omitempty"`
	// Worse and Improved are set only when both sides are applicable and the
	// difference exceeds a 1e-9 tolerance.
	Worse    bool `json:"worse"`
	Improved bool `json:"improved"`
}

// Comparison is a like-for-like baseline-vs-candidate comparison.
type Comparison struct {
	Target        string `json:"target"`
	Archetype     string `json:"archetype"`
	Partition     string `json:"partition"`
	Seed          int64  `json:"seed"`
	Budget        Budget `json:"budget"`
	ScorerVersion string `json:"scorer_version"`
	// Comparable is how many metrics were applicable on both sides and carry a
	// stated direction.
	Comparable int     `json:"comparable_metrics"`
	Deltas     []Delta `json:"deltas"`
	// NonInferior is true only with at least one comparable metric and no
	// metric worse than the baseline. Silence is never non-inferiority.
	NonInferior bool `json:"non_inferior"`
}

// Compare reports the per-metric delta between a baseline and a candidate card
// at equal seed and budget. It refuses runs that are not like-for-like, and it
// reports a metric that only one side carries or that is not applicable on both
// sides without judging it.
func Compare(baseline, candidate ScoreCard) (Comparison, error) {
	if reasons := compareMismatches(baseline, candidate); len(reasons) > 0 {
		return Comparison{}, fmt.Errorf("%w: %s", ErrIncomparable, strings.Join(reasons, "; "))
	}

	cmp := Comparison{
		Target:        candidate.Target,
		Archetype:     candidate.Archetype,
		Partition:     candidate.Partition,
		Seed:          candidate.Seed,
		Budget:        candidate.Budget,
		ScorerVersion: candidate.ScorerVersion,
	}
	byKey := make(map[string]Metric, len(baseline.Metrics))
	for _, m := range baseline.Metrics {
		byKey[m.Key] = m
	}
	for _, c := range candidate.Metrics {
		b, ok := byKey[c.Key]
		if !ok {
			continue
		}
		d := Delta{
			Key:        c.Key,
			Baseline:   b,
			Candidate:  c,
			Difference: c.Value - b.Value,
			Direction:  metricDirections[c.Key],
		}
		if b.Applicable && c.Applicable && d.Direction != "" {
			cmp.Comparable++
			if math.Abs(d.Difference) > comparisonTolerance {
				worse := d.Difference < 0
				if d.Direction == LowerIsBetter {
					worse = d.Difference > 0
				}
				d.Worse = worse
				d.Improved = !worse
			}
		}
		cmp.Deltas = append(cmp.Deltas, d)
	}
	cmp.NonInferior = cmp.Comparable > 0
	for _, d := range cmp.Deltas {
		if d.Worse {
			cmp.NonInferior = false
			break
		}
	}
	return cmp, nil
}

// compareMismatches lists every axis on which two cards are not like-for-like,
// in a fixed order.
func compareMismatches(baseline, candidate ScoreCard) []string {
	var reasons []string
	if baseline.Target != candidate.Target {
		reasons = append(reasons, fmt.Sprintf("target %q is not %q", candidate.Target, baseline.Target))
	}
	if baseline.Archetype != candidate.Archetype {
		reasons = append(reasons, fmt.Sprintf("archetype %q is not %q", candidate.Archetype, baseline.Archetype))
	}
	if baseline.Partition != candidate.Partition {
		reasons = append(reasons, fmt.Sprintf("partition %q is not %q", candidate.Partition, baseline.Partition))
	}
	if baseline.Seed != candidate.Seed {
		reasons = append(reasons, fmt.Sprintf("seed %d is not %d", candidate.Seed, baseline.Seed))
	}
	if baseline.Budget != candidate.Budget {
		reasons = append(reasons, fmt.Sprintf("budget %+v is not %+v", candidate.Budget, baseline.Budget))
	}
	if baseline.ScorerVersion != candidate.ScorerVersion {
		reasons = append(reasons, fmt.Sprintf("scorer version %q is not %q", candidate.ScorerVersion, baseline.ScorerVersion))
	}
	return reasons
}

// AdoptionEligible reports whether a card may gate a methodology adoption. It
// refuses with ErrNotAdoptionEvidence and every reason at once.
func AdoptionEligible(card ScoreCard) error {
	var reasons []string
	if card.Partition != PartitionHeldOut {
		reasons = append(reasons, fmt.Sprintf("partition %q is not %s", card.Partition, PartitionHeldOut))
	}
	if card.Archetype != ArchetypeVulnerable {
		reasons = append(reasons, fmt.Sprintf("archetype %q is not %s, so recall is not measured", card.Archetype, ArchetypeVulnerable))
	}
	if card.ScorerVersion != ScorerVersion {
		reasons = append(reasons, fmt.Sprintf("scorer version %q is not the current %q", card.ScorerVersion, ScorerVersion))
	}
	if card.EngagementID == 0 {
		reasons = append(reasons, "the run names no engagement")
	}
	if len(reasons) == 0 {
		return nil
	}
	return fmt.Errorf("%w: %s", ErrNotAdoptionEvidence, strings.Join(reasons, "; "))
}
