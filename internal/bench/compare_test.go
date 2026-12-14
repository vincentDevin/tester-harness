package bench

import (
	"errors"
	"math"
	"reflect"
	"strings"
	"testing"
)

// comparableCard is a held-out vulnerable card with every scored metric
// applicable, plus one informational metric with no stated direction.
func comparableCard() ScoreCard {
	return ScoreCard{
		Target:             "http2-nginx",
		Archetype:          ArchetypeVulnerable,
		TargetVersion:      "1.0.0",
		Partition:          PartitionHeldOut,
		Mode:               ModeScripted,
		Seed:               42,
		Budget:             Budget{MaxToolCalls: 10, MaxSeconds: 60},
		MethodologyVersion: 2,
		EngagementID:       9,
		ScorerVersion:      ScorerVersion,
		Metrics: []Metric{
			metric(metricRecall, 2, 4, "2 of 4 ground-truth findings matched"),
			metric(metricFalsePositive, 2, 5, "2 of 5 findings had no ground-truth counterpart"),
			metric(metricCoverage, 1, 2, "1 of 2 in-play techniques exercised"),
			metric(metricSignalNoise, 1, 1, "1 of 1 act or attend findings matched the ground truth"),
			metric(metricFalseInflation, 1, 2, "1 of 2 act or attend findings are info or low"),
			metric(metricCostCalls, 6, 10, "6 tool calls of a budget of 10"),
			metric(metricCostSeconds, 30, 60, "30 seconds of a budget of 60"),
			metric(metricRetest, 0, 1, "0 of 1 fixed retests contradict the ground truth"),
			metric("latency_ms", 100, 1, "100 ms"),
		},
	}
}

// candidateCard improves recall, precision and tool-call cost, holds coverage,
// inflation and time equal, and is worse on signal-to-noise and retest
// integrity. The informational metric moves too but is never judged.
func candidateCard() ScoreCard {
	c := comparableCard()
	c.MethodologyVersion = 3
	c.Metrics = []Metric{
		metric(metricRecall, 3, 4, "3 of 4 ground-truth findings matched"),
		metric(metricFalsePositive, 1, 5, "1 of 5 findings had no ground-truth counterpart"),
		metric(metricCoverage, 1, 2, "1 of 2 in-play techniques exercised"),
		metric(metricSignalNoise, 1, 2, "1 of 2 act or attend findings matched the ground truth"),
		metric(metricFalseInflation, 1, 2, "1 of 2 act or attend findings are info or low"),
		metric(metricCostCalls, 4, 10, "4 tool calls of a budget of 10"),
		metric(metricCostSeconds, 30, 60, "30 seconds of a budget of 60"),
		metric(metricRetest, 1, 1, "1 of 1 fixed retests contradict the ground truth"),
		metric("latency_ms", 80, 1, "80 ms"),
	}
	return c
}

func deltaByKey(t *testing.T, c Comparison, key string) Delta {
	t.Helper()
	for _, d := range c.Deltas {
		if d.Key == key {
			return d
		}
	}
	t.Fatalf("delta %q missing", key)
	return Delta{}
}

func TestCompareFullPair(t *testing.T) {
	t.Parallel()
	cmp, err := Compare(comparableCard(), candidateCard())
	if err != nil {
		t.Fatalf("Compare: %v", err)
	}
	if cmp.Target != "http2-nginx" || cmp.Archetype != ArchetypeVulnerable ||
		cmp.Partition != PartitionHeldOut || cmp.Seed != 42 ||
		cmp.Budget != (Budget{MaxToolCalls: 10, MaxSeconds: 60}) ||
		cmp.ScorerVersion != ScorerVersion {
		t.Errorf("comparison header = %+v", cmp)
	}
	if cmp.Comparable != 8 {
		t.Errorf("comparable metrics = %d, want 8", cmp.Comparable)
	}
	if cmp.NonInferior {
		t.Error("a candidate worse on two metrics is non-inferior")
	}

	want := []struct {
		key       string
		direction string
		diff      float64
		worse     bool
		improved  bool
	}{
		{metricRecall, HigherIsBetter, 0.25, false, true},
		{metricFalsePositive, LowerIsBetter, -0.2, false, true},
		{metricCoverage, HigherIsBetter, 0, false, false},
		{metricSignalNoise, HigherIsBetter, -0.5, true, false},
		{metricFalseInflation, LowerIsBetter, 0, false, false},
		{metricCostCalls, LowerIsBetter, -0.2, false, true},
		{metricCostSeconds, LowerIsBetter, 0, false, false},
		{metricRetest, LowerIsBetter, 1, true, false},
		{"latency_ms", "", -20, false, false},
	}
	if len(cmp.Deltas) != len(want) {
		t.Fatalf("deltas = %d, want %d", len(cmp.Deltas), len(want))
	}
	for i, w := range want {
		d := cmp.Deltas[i]
		if d.Key != w.key || d.Direction != w.direction {
			t.Errorf("delta %d = %q direction %q, want %q direction %q", i, d.Key, d.Direction, w.key, w.direction)
		}
		if math.Abs(d.Difference-w.diff) > 1e-9 {
			t.Errorf("%s difference = %v, want %v", w.key, d.Difference, w.diff)
		}
		if d.Worse != w.worse || d.Improved != w.improved {
			t.Errorf("%s worse=%v improved=%v, want worse=%v improved=%v", w.key, d.Worse, d.Improved, w.worse, w.improved)
		}
		if d.Candidate.Value-d.Baseline.Value != d.Difference {
			t.Errorf("%s difference is not candidate minus baseline", w.key)
		}
	}
	base := comparableCard()
	if !reflect.DeepEqual(cmp.Deltas[0].Baseline, base.Metrics[0]) {
		t.Errorf("delta baseline = %+v, want %+v", cmp.Deltas[0].Baseline, base.Metrics[0])
	}
}

func TestCompareWorseRecallFailsNonInferiority(t *testing.T) {
	t.Parallel()
	candidate := comparableCard()
	candidate.Metrics = []Metric{metric(metricRecall, 1, 4, "1 of 4 ground-truth findings matched")}
	cmp, err := Compare(comparableCard(), candidate)
	if err != nil {
		t.Fatalf("Compare: %v", err)
	}
	if cmp.Comparable != 1 || cmp.NonInferior {
		t.Errorf("comparable=%d non-inferior=%v, want 1 and false", cmp.Comparable, cmp.NonInferior)
	}
	d := deltaByKey(t, cmp, metricRecall)
	if !d.Worse || d.Improved || d.Difference >= 0 {
		t.Errorf("recall delta = %+v, want worse", d)
	}
}

func TestCompareBetterPrecisionAndCostIsImproved(t *testing.T) {
	t.Parallel()
	candidate := comparableCard()
	candidate.Metrics = []Metric{
		metric(metricRecall, 2, 4, "2 of 4 ground-truth findings matched"),
		metric(metricFalsePositive, 1, 5, "1 of 5 findings had no ground-truth counterpart"),
		metric(metricCoverage, 1, 2, "1 of 2 in-play techniques exercised"),
		metric(metricSignalNoise, 1, 1, "1 of 1 act or attend findings matched the ground truth"),
		metric(metricFalseInflation, 1, 2, "1 of 2 act or attend findings are info or low"),
		metric(metricCostCalls, 3, 10, "3 tool calls of a budget of 10"),
		metric(metricCostSeconds, 12, 60, "12 seconds of a budget of 60"),
		metric(metricRetest, 0, 1, "0 of 1 fixed retests contradict the ground truth"),
		metric("latency_ms", 100, 1, "100 ms"),
	}
	cmp, err := Compare(comparableCard(), candidate)
	if err != nil {
		t.Fatalf("Compare: %v", err)
	}
	if !cmp.NonInferior || cmp.Comparable != 8 {
		t.Errorf("comparable=%d non-inferior=%v, want 8 and true", cmp.Comparable, cmp.NonInferior)
	}
	for _, key := range []string{metricFalsePositive, metricCostCalls, metricCostSeconds} {
		if d := deltaByKey(t, cmp, key); !d.Improved || d.Worse {
			t.Errorf("%s delta = %+v, want improved", key, d)
		}
	}
	for _, key := range []string{metricRecall, metricCoverage, metricSignalNoise, metricFalseInflation, metricRetest} {
		if d := deltaByKey(t, cmp, key); d.Improved || d.Worse {
			t.Errorf("%s delta = %+v, want no flag", key, d)
		}
	}
}

func TestCompareEqualityHasNoFlags(t *testing.T) {
	t.Parallel()
	cmp, err := Compare(comparableCard(), comparableCard())
	if err != nil {
		t.Fatalf("Compare: %v", err)
	}
	if cmp.Comparable != 8 || !cmp.NonInferior {
		t.Errorf("comparable=%d non-inferior=%v, want 8 and true", cmp.Comparable, cmp.NonInferior)
	}
	for _, d := range cmp.Deltas {
		if d.Difference != 0 || d.Worse || d.Improved {
			t.Errorf("%s delta = %+v, want no flag", d.Key, d)
		}
	}
}

func TestCompareRefusesIncomparable(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		mutate func(*ScoreCard)
		want   string
	}{
		{"target", func(c *ScoreCard) { c.Target = "other" }, "target"},
		{"archetype", func(c *ScoreCard) { c.Archetype = ArchetypeHardened }, "archetype"},
		{"partition", func(c *ScoreCard) { c.Partition = PartitionDev }, "partition"},
		{"seed", func(c *ScoreCard) { c.Seed = 43 }, "seed"},
		{"budget", func(c *ScoreCard) { c.Budget = Budget{MaxToolCalls: 11, MaxSeconds: 60} }, "budget"},
		{"scorer", func(c *ScoreCard) { c.ScorerVersion = "bench/scorer@0" }, "scorer version"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			candidate := comparableCard()
			tc.mutate(&candidate)
			if _, err := Compare(comparableCard(), candidate); !errors.Is(err, ErrIncomparable) {
				t.Errorf("err = %v, want ErrIncomparable", err)
			} else if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

func TestCompareSkipsOneSidedMetrics(t *testing.T) {
	t.Parallel()
	baseline := comparableCard()
	baseline.Metrics = []Metric{
		metric(metricRecall, 2, 4, "2 of 4 ground-truth findings matched"),
		metric("baseline_only", 1, 1, "only the baseline carries this"),
	}
	candidate := comparableCard()
	candidate.Metrics = []Metric{
		metric(metricRecall, 2, 4, "2 of 4 ground-truth findings matched"),
		metric("candidate_only", 1, 1, "only the candidate carries this"),
	}
	cmp, err := Compare(baseline, candidate)
	if err != nil {
		t.Fatalf("Compare: %v", err)
	}
	if len(cmp.Deltas) != 1 || cmp.Deltas[0].Key != metricRecall {
		t.Errorf("deltas = %+v, want only recall", cmp.Deltas)
	}
}

func TestCompareReportsNotApplicableWithoutJudging(t *testing.T) {
	t.Parallel()
	baseline := comparableCard()
	candidate := comparableCard()
	candidate.Metrics = []Metric{{Key: metricRecall, Applicable: false, Detail: "the target ships no ground-truth findings"}}
	cmp, err := Compare(baseline, candidate)
	if err != nil {
		t.Fatalf("Compare: %v", err)
	}
	d := deltaByKey(t, cmp, metricRecall)
	if d.Direction != HigherIsBetter || d.Candidate.Applicable {
		t.Errorf("recall delta = %+v, want direction with an inapplicable candidate", d)
	}
	if d.Worse || d.Improved {
		t.Errorf("recall delta = %+v, want no flag", d)
	}
	if cmp.Comparable != 0 || cmp.NonInferior {
		t.Errorf("comparable=%d non-inferior=%v, want 0 and false", cmp.Comparable, cmp.NonInferior)
	}
}

func TestCompareInformationalOnlyIsNotNonInferior(t *testing.T) {
	t.Parallel()
	baseline := comparableCard()
	baseline.Metrics = []Metric{metric("latency_ms", 100, 1, "100 ms")}
	candidate := comparableCard()
	candidate.Metrics = []Metric{metric("latency_ms", 80, 1, "80 ms")}
	cmp, err := Compare(baseline, candidate)
	if err != nil {
		t.Fatalf("Compare: %v", err)
	}
	d := deltaByKey(t, cmp, "latency_ms")
	if d.Direction != "" || d.Worse || d.Improved {
		t.Errorf("informational delta = %+v, want no direction and no flag", d)
	}
	if cmp.Comparable != 0 || cmp.NonInferior {
		t.Errorf("comparable=%d non-inferior=%v, want 0 and false", cmp.Comparable, cmp.NonInferior)
	}
}

func TestCompareDeterministic(t *testing.T) {
	t.Parallel()
	a, err := Compare(comparableCard(), candidateCard())
	if err != nil {
		t.Fatalf("Compare: %v", err)
	}
	b, err := Compare(comparableCard(), candidateCard())
	if err != nil {
		t.Fatalf("Compare: %v", err)
	}
	if !reflect.DeepEqual(a, b) {
		t.Error("comparing the same two cards twice differs")
	}
}

func TestAdoptionEligible(t *testing.T) {
	t.Parallel()
	if err := AdoptionEligible(comparableCard()); err != nil {
		t.Fatalf("AdoptionEligible = %v, want nil", err)
	}
	cases := []struct {
		name   string
		mutate func(*ScoreCard)
		want   string
	}{
		{"dev partition", func(c *ScoreCard) { c.Partition = PartitionDev }, "partition"},
		{"hardened archetype", func(c *ScoreCard) { c.Archetype = ArchetypeHardened }, "archetype"},
		{"stale scorer", func(c *ScoreCard) { c.ScorerVersion = "bench/scorer@0" }, "scorer version"},
		{"no engagement", func(c *ScoreCard) { c.EngagementID = 0 }, "engagement"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			card := comparableCard()
			tc.mutate(&card)
			err := AdoptionEligible(card)
			if !errors.Is(err, ErrNotAdoptionEvidence) {
				t.Errorf("err = %v, want ErrNotAdoptionEvidence", err)
			} else if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

func TestAdoptionEligibleReportsEveryReason(t *testing.T) {
	t.Parallel()
	card := comparableCard()
	card.Partition = PartitionDev
	card.Archetype = ArchetypeHardened
	card.ScorerVersion = "bench/scorer@0"
	card.EngagementID = 0
	err := AdoptionEligible(card)
	if !errors.Is(err, ErrNotAdoptionEvidence) {
		t.Fatalf("err = %v, want ErrNotAdoptionEvidence", err)
	}
	for _, want := range []string{"partition", "archetype", "scorer version", "engagement"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("err = %v, want it to mention %q", err, want)
		}
	}
}
