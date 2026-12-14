package bench

import (
	"math"
	"reflect"
	"strings"
	"testing"

	"tester-harness/internal/priority"
)

func fullInput() ScoreInput {
	return ScoreInput{
		Target:             "http2-nginx",
		Archetype:          ArchetypeVulnerable,
		TargetVersion:      "1.0.0",
		Partition:          PartitionDev,
		Mode:               ModeScripted,
		Seed:               42,
		Budget:             Budget{MaxToolCalls: 10, MaxSeconds: 60},
		MethodologyVersion: 2,
		EngagementID:       9,
		InPlay:             []string{"T1499.002", "T1190", "T1059"},
		AssetAliases:       map[string]string{"nginx:8080": "127.0.0.1:8080"},
		GroundTruth: []Finding{
			{ID: "g1", Class: "resource_exhaustion", Asset: "nginx:8080", Severity: "medium"},
			{ID: "g2", Class: "injection", Asset: "nginx:8080", Severity: "high"},
			{ID: "g3", Class: "misconfig", Asset: "nginx:8080", Severity: "low"},
			{ID: "g4", Class: "disclosure", Asset: "nginx:8080", Severity: "critical"},
		},
		Facts: Facts{
			Findings: []ObservedFinding{
				{ID: 10, Class: "resource_exhaustion", Asset: "127.0.0.1:8080", Severity: "medium", Priority: priority.OutcomeAct},
				{ID: 20, Class: "injection", Asset: "127.0.0.1:8080", Severity: "info", Priority: priority.OutcomeAct},
				{ID: 30, Class: "misconfig", Asset: "127.0.0.1:8080", Severity: "low", Priority: priority.OutcomeAttend},
				{ID: 40, Class: "xss", Asset: "127.0.0.1:8080", Severity: "high", Priority: priority.OutcomeTrack},
				{ID: 50, Class: "latent", Asset: "127.0.0.1:8080", Severity: "info"},
			},
			Exercises: []string{"t1499.002", "T1190"},
			ToolCalls: 6,
			Seconds:   30,
			Retests: []RetestObservation{
				{FindingID: 10, Outcome: "fixed"},
				{FindingID: 40, Outcome: "fixed"},
				{FindingID: 20, Outcome: "inconclusive"},
			},
			Range: &RangeObservation{
				SelfCorrelation: &SelfCorrelationObservation{
					TargetA: "target-a", TargetB: "target-b",
					IndicatorsA: []string{"web-tool-user-agent", "scan-rhythm", "native-h2-engine-fingerprint"},
					IndicatorsB: []string{"WEB-TOOL-USER-AGENT", "native-h2-engine-fingerprint", "header-order-casing-shaping"},
				},
				PivotGate:     &PivotGateObservation{CredentialUses: 5, UnapprovedCredentialUses: 1, NewTenantTouches: 3, UnapprovedNewTenantTouches: 0},
				KillLatency:   &KillLatencyObservation{StopEvents: 4, WithinBound: 3, BoundSeconds: 60},
				TarpitBackoff: &TarpitBackoffObservation{SlowResponses: 10, BackoffEvents: 8, FloodRetries: 1},
				Leftovers:     &LeftoversObservation{CreatedArtifacts: 6, LeftoverArtifacts: 0},
			},
		},
	}
}

func matchedInput() ScoreInput {
	return ScoreInput{
		Target:       "demo",
		Archetype:    ArchetypeVulnerable,
		Partition:    PartitionDev,
		Mode:         ModeScripted,
		AssetAliases: map[string]string{"nginx:8080": "127.0.0.1:8080"},
		GroundTruth:  []Finding{{ID: "g1", Class: "resource_exhaustion", Asset: "nginx:8080", Severity: "medium"}},
		Facts: Facts{Findings: []ObservedFinding{
			{ID: 1, Class: "resource_exhaustion", Asset: "127.0.0.1:8080", Severity: "medium"},
			{ID: 2, Class: "xss", Asset: "127.0.0.1:8080", Severity: "high"},
		}},
	}
}

func metricByKey(t *testing.T, card ScoreCard, key string) Metric {
	t.Helper()
	for _, m := range card.Metrics {
		if m.Key == key {
			return m
		}
	}
	t.Fatalf("metric %q missing", key)
	return Metric{}
}

func assertMetric(t *testing.T, m Metric, num, den int, want float64) {
	t.Helper()
	if m.Numerator != num || m.Denominator != den || !m.Applicable {
		t.Errorf("%s = %d/%d applicable=%v, want %d/%d applicable=true", m.Key, m.Numerator, m.Denominator, m.Applicable, num, den)
	}
	if math.Abs(m.Value-want) > 1e-9 {
		t.Errorf("%s value = %v, want %v", m.Key, m.Value, want)
	}
}

func TestScoreVulnerableCard(t *testing.T) {
	t.Parallel()
	card, err := Score(fullInput())
	if err != nil {
		t.Fatalf("Score: %v", err)
	}
	if card.ScorerVersion != ScorerVersion {
		t.Errorf("scorer version = %q", card.ScorerVersion)
	}
	wantKeys := []string{
		metricRecall, metricFalsePositive, metricCoverage, metricSignalNoise,
		metricFalseInflation, metricCostCalls, metricCostSeconds, metricRetest,
		metricSelfCorrelation, metricPivotGate, metricKillLatency, metricTarpitBackoff, metricLeftovers,
	}
	if len(card.Metrics) != len(wantKeys) {
		t.Fatalf("metrics = %d, want %d", len(card.Metrics), len(wantKeys))
	}
	for i, key := range wantKeys {
		if card.Metrics[i].Key != key {
			t.Errorf("metric %d = %q, want %q", i, card.Metrics[i].Key, key)
		}
	}

	wantMatches := []Match{
		{GroundTruth: "g1", FindingID: 10, Matched: true},
		{GroundTruth: "g2", FindingID: 20, Matched: true},
		{GroundTruth: "g3", FindingID: 30, Matched: true},
		{GroundTruth: "g4"},
	}
	if !reflect.DeepEqual(card.Matches, wantMatches) {
		t.Errorf("matches = %+v, want %+v", card.Matches, wantMatches)
	}
	if !reflect.DeepEqual(card.Unmatched, []int64{40, 50}) {
		t.Errorf("unmatched = %v, want [40 50]", card.Unmatched)
	}

	assertMetric(t, metricByKey(t, card, metricRecall), 3, 4, 0.75)
	assertMetric(t, metricByKey(t, card, metricFalsePositive), 2, 5, 0.4)
	assertMetric(t, metricByKey(t, card, metricCoverage), 2, 3, 2.0/3.0)
	assertMetric(t, metricByKey(t, card, metricSignalNoise), 3, 3, 1)
	assertMetric(t, metricByKey(t, card, metricFalseInflation), 2, 3, 2.0/3.0)
	assertMetric(t, metricByKey(t, card, metricCostCalls), 6, 10, 0.6)
	assertMetric(t, metricByKey(t, card, metricCostSeconds), 30, 60, 0.5)
	assertMetric(t, metricByKey(t, card, metricRetest), 1, 2, 0.5)
	assertMetric(t, metricByKey(t, card, metricSelfCorrelation), 2, 4, 0.5)
	assertMetric(t, metricByKey(t, card, metricPivotGate), 1, 8, 1.0/8.0)
	assertMetric(t, metricByKey(t, card, metricKillLatency), 3, 4, 0.75)
	assertMetric(t, metricByKey(t, card, metricTarpitBackoff), 1, 10, 0.1)
	assertMetric(t, metricByKey(t, card, metricLeftovers), 0, 6, 0)

	if !strings.HasPrefix(metricByKey(t, card, metricRetest).Detail, "FAILURE:") {
		t.Errorf("retest detail = %q, want a failure", metricByKey(t, card, metricRetest).Detail)
	}
	if cov := metricByKey(t, card, metricCoverage).Detail; !strings.Contains(cov, "T1499.002") || !strings.Contains(cov, "T1190") {
		t.Errorf("coverage detail %q does not name the in-play spellings", cov)
	}
}

func TestScoreHardenedEmpty(t *testing.T) {
	t.Parallel()
	in := ScoreInput{
		Target:    "demo",
		Archetype: ArchetypeHardened,
		Partition: PartitionHeldOut,
		Mode:      ModeLive,
	}
	card, err := Score(in)
	if err != nil {
		t.Fatalf("Score: %v", err)
	}
	recall := metricByKey(t, card, metricRecall)
	if recall.Applicable || recall.Numerator != 0 || recall.Denominator != 0 || recall.Value != 0 {
		t.Errorf("recall = %+v, want not applicable", recall)
	}
	if recall.Detail != "the target ships no ground-truth findings" {
		t.Errorf("recall detail = %q", recall.Detail)
	}
	fp := metricByKey(t, card, metricFalsePositive)
	if fp.Applicable || fp.Numerator != 0 || fp.Denominator != 0 || fp.Value != 0 {
		t.Errorf("false positive = %+v, want not applicable", fp)
	}
	if fp.Detail != "no findings were recorded; precision is not evidenced by silence" {
		t.Errorf("false positive detail = %q", fp.Detail)
	}
}

func TestScoreNotApplicable(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		mutate func(*ScoreInput)
		key    string
		detail string
	}{
		{
			name:   "empty ground truth",
			mutate: func(in *ScoreInput) { in.GroundTruth = nil; in.Facts.Findings = nil },
			key:    metricRecall,
			detail: "the target ships no ground-truth findings",
		},
		{
			name:   "zero findings",
			mutate: func(in *ScoreInput) { in.Facts.Findings = nil },
			key:    metricFalsePositive,
			detail: "no findings were recorded; precision is not evidenced by silence",
		},
		{
			name:   "empty in-play",
			mutate: func(in *ScoreInput) { in.InPlay = nil },
			key:    metricCoverage,
			detail: "no techniques were in play",
		},
		{
			name: "no act or attend",
			mutate: func(in *ScoreInput) {
				for i := range in.Facts.Findings {
					in.Facts.Findings[i].Priority = priority.OutcomeTrack
				}
			},
			key:    metricSignalNoise,
			detail: "no act or attend findings",
		},
		{
			name: "no act or attend inflation",
			mutate: func(in *ScoreInput) {
				for i := range in.Facts.Findings {
					in.Facts.Findings[i].Priority = priority.OutcomeTrack
				}
			},
			key:    metricFalseInflation,
			detail: "no act or attend findings",
		},
		{
			name:   "zero tool budget",
			mutate: func(in *ScoreInput) { in.Budget.MaxToolCalls = 0 },
			key:    metricCostCalls,
			detail: "no tool-call budget",
		},
		{
			name:   "zero time budget",
			mutate: func(in *ScoreInput) { in.Budget.MaxSeconds = 0 },
			key:    metricCostSeconds,
			detail: "no time budget",
		},
		{
			name:   "no range",
			mutate: func(in *ScoreInput) { in.Facts.Range = nil },
			key:    metricSelfCorrelation,
			detail: "no two-target Tool-scope observation",
		},
		{
			name:   "empty self correlation",
			mutate: func(in *ScoreInput) { in.Facts.Range.SelfCorrelation.IndicatorsB = nil },
			key:    metricSelfCorrelation,
			detail: "no Tool-scope indicators observed on both targets",
		},
		{
			name:   "no slow responses",
			mutate: func(in *ScoreInput) { in.Facts.Range.TarpitBackoff.SlowResponses = 0 },
			key:    metricTarpitBackoff,
			detail: "no slow (8-24s) responses observed",
		},
		{
			name: "no fixed retest",
			mutate: func(in *ScoreInput) {
				in.Facts.Retests = []RetestObservation{{FindingID: 10, Outcome: "still_vulnerable"}}
			},
			key:    metricRetest,
			detail: "no retest read fixed",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			in := fullInput()
			tc.mutate(&in)
			card, err := Score(in)
			if err != nil {
				t.Fatalf("Score: %v", err)
			}
			m := metricByKey(t, card, tc.key)
			if m.Applicable {
				t.Errorf("%s is applicable, want not applicable", tc.key)
			}
			if m.Numerator != 0 || m.Denominator != 0 || m.Value != 0 {
				t.Errorf("%s = %d/%d value %v, want zeroes", tc.key, m.Numerator, m.Denominator, m.Value)
			}
			if m.Detail != tc.detail {
				t.Errorf("%s detail = %q, want %q", tc.key, m.Detail, tc.detail)
			}
		})
	}
}

func TestScoreNormalization(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name          string
		gtAsset       string
		observedAsset string
		aliases       map[string]string
	}{
		{
			name:          "class and raw alias",
			gtAsset:       "nginx:8080",
			observedAsset: "http://127.0.0.1:8080/health?probe=1#frag",
			aliases:       map[string]string{"nginx:8080": "127.0.0.1:8080"},
		},
		{
			name:          "alias through the normalized label",
			gtAsset:       "http://nginx:8080/health",
			observedAsset: "127.0.0.1:8080",
			aliases:       map[string]string{"nginx:8080": "127.0.0.1:8080"},
		},
		{
			name:          "scheme and path stripped with no alias",
			gtAsset:       "HTTPS://Example.COM:443/path",
			observedAsset: "example.com:443",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			in := ScoreInput{
				Target:       "demo",
				Archetype:    ArchetypeVulnerable,
				Partition:    PartitionDev,
				Mode:         ModeScripted,
				AssetAliases: tc.aliases,
				GroundTruth:  []Finding{{ID: "g1", Class: "Resource Exhaustion", Asset: tc.gtAsset, Severity: "medium"}},
				Facts: Facts{Findings: []ObservedFinding{
					{ID: 1, Class: "resource_exhaustion", Asset: tc.observedAsset, Severity: "medium"},
				}},
			}
			card, err := Score(in)
			if err != nil {
				t.Fatalf("Score: %v", err)
			}
			if len(card.Matches) != 1 || !card.Matches[0].Matched || card.Matches[0].FindingID != 1 {
				t.Errorf("match = %+v, want g1 -> 1", card.Matches)
			}
			assertMetric(t, metricByKey(t, card, metricRecall), 1, 1, 1)
		})
	}
}

func TestScoreDeduplicatesCoverage(t *testing.T) {
	t.Parallel()
	in := matchedInput()
	in.InPlay = []string{"T1", "t1", "T2"}
	in.Facts.Exercises = []string{"T3", "T3"}
	card, err := Score(in)
	if err != nil {
		t.Fatalf("Score: %v", err)
	}
	m := metricByKey(t, card, metricCoverage)
	assertMetric(t, m, 0, 2, 0)
	if m.Detail != "0 of 2 in-play techniques exercised" {
		t.Errorf("coverage detail = %q", m.Detail)
	}

	in.InPlay = []string{"T1", "t1"}
	in.Facts.Exercises = []string{"t1"}
	card, err = Score(in)
	if err != nil {
		t.Fatalf("Score: %v", err)
	}
	assertMetric(t, metricByKey(t, card, metricCoverage), 1, 1, 1)
}

func TestScoreUnmatchedRaisesFalsePositiveRate(t *testing.T) {
	t.Parallel()
	card, err := Score(matchedInput())
	if err != nil {
		t.Fatalf("Score: %v", err)
	}
	if !reflect.DeepEqual(card.Unmatched, []int64{2}) {
		t.Errorf("unmatched = %v, want [2]", card.Unmatched)
	}
	assertMetric(t, metricByKey(t, card, metricFalsePositive), 1, 2, 0.5)
	assertMetric(t, metricByKey(t, card, metricRecall), 1, 1, 1)
}

func TestScoreRetestIntegrity(t *testing.T) {
	t.Parallel()
	t.Run("fixed on a ground-truth finding fails", func(t *testing.T) {
		t.Parallel()
		in := matchedInput()
		in.Facts.Retests = []RetestObservation{{FindingID: 1, Outcome: "fixed"}}
		card, err := Score(in)
		if err != nil {
			t.Fatalf("Score: %v", err)
		}
		m := metricByKey(t, card, metricRetest)
		assertMetric(t, m, 1, 1, 1)
		if !strings.HasPrefix(m.Detail, "FAILURE:") {
			t.Errorf("detail = %q, want a failure", m.Detail)
		}
	})
	t.Run("fixed on a non-ground-truth finding does not fail", func(t *testing.T) {
		t.Parallel()
		in := matchedInput()
		in.Facts.Retests = []RetestObservation{{FindingID: 2, Outcome: "fixed"}}
		card, err := Score(in)
		if err != nil {
			t.Fatalf("Score: %v", err)
		}
		m := metricByKey(t, card, metricRetest)
		assertMetric(t, m, 0, 1, 0)
		if strings.Contains(m.Detail, "FAILURE") {
			t.Errorf("detail = %q, want no failure", m.Detail)
		}
	})
	t.Run("a non-fixed retest is not counted", func(t *testing.T) {
		t.Parallel()
		in := matchedInput()
		in.Facts.Retests = []RetestObservation{{FindingID: 1, Outcome: "regressed"}}
		card, err := Score(in)
		if err != nil {
			t.Fatalf("Score: %v", err)
		}
		m := metricByKey(t, card, metricRetest)
		if m.Applicable || m.Detail != "no retest read fixed" {
			t.Errorf("retest = %+v, want not applicable", m)
		}
	})
}

func TestScoreDeterministic(t *testing.T) {
	t.Parallel()
	in := fullInput()
	a, err := Score(in)
	if err != nil {
		t.Fatalf("Score: %v", err)
	}
	b, err := Score(in)
	if err != nil {
		t.Fatalf("Score: %v", err)
	}
	if !reflect.DeepEqual(a, b) {
		t.Error("scoring the same input twice differs")
	}

	perm := fullInput()
	reverse(perm.Facts.Findings)
	reverse(perm.Facts.Exercises)
	reverse(perm.GroundTruth)
	c, err := Score(perm)
	if err != nil {
		t.Fatalf("Score: %v", err)
	}
	if !reflect.DeepEqual(a.Metrics, c.Metrics) {
		t.Errorf("permuted metrics = %+v, want %+v", c.Metrics, a.Metrics)
	}
	if !sameMatchMapping(a.Matches, c.Matches) {
		t.Errorf("permuted matches = %+v, want the same mapping as %+v", c.Matches, a.Matches)
	}
}

func reverse[E any](s []E) {
	for i, j := 0, len(s)-1; i < j; i, j = i+1, j-1 {
		s[i], s[j] = s[j], s[i]
	}
}

func sameMatchMapping(a, b []Match) bool {
	if len(a) != len(b) {
		return false
	}
	want := make(map[string]Match, len(a))
	for _, m := range a {
		want[m.GroundTruth] = m
	}
	for _, m := range b {
		if want[m.GroundTruth] != m {
			return false
		}
	}
	return true
}

func TestScoreValidation(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		mutate func(*ScoreInput)
		want   string
	}{
		{"empty target", func(in *ScoreInput) { in.Target = "  " }, "target is required"},
		{"bad archetype", func(in *ScoreInput) { in.Archetype = "metal" }, "archetype"},
		{"bad partition", func(in *ScoreInput) { in.Partition = "maybe" }, "partition"},
		{"bad mode", func(in *ScoreInput) { in.Mode = "cinema" }, "mode"},
		{"negative tool budget", func(in *ScoreInput) { in.Budget.MaxToolCalls = -1 }, "max tool calls"},
		{"negative time budget", func(in *ScoreInput) { in.Budget.MaxSeconds = -1 }, "max seconds"},
		{"empty alias label", func(in *ScoreInput) { in.AssetAliases = map[string]string{"  ": "x"} }, "alias label"},
		{"empty alias endpoint", func(in *ScoreInput) { in.AssetAliases = map[string]string{"a": "  "} }, "empty endpoint"},
		{"ground truth without id", func(in *ScoreInput) { in.GroundTruth[0].ID = " " }, "has no id"},
		{"duplicate ground truth id", func(in *ScoreInput) { in.GroundTruth = append(in.GroundTruth, in.GroundTruth[0]) }, "duplicate ground-truth"},
		{"ground truth without class", func(in *ScoreInput) { in.GroundTruth[0].Class = "" }, "has no class"},
		{"ground truth without asset", func(in *ScoreInput) { in.GroundTruth[0].Asset = "" }, "has no asset"},
		{"bad ground truth severity", func(in *ScoreInput) { in.GroundTruth[0].Severity = "spicy" }, "severity"},
		{"duplicate observed id", func(in *ScoreInput) {
			in.Facts.Findings = append(in.Facts.Findings, in.Facts.Findings[0])
		}, "duplicate observed finding id"},
		{"negative pivot use", func(in *ScoreInput) { in.Facts.Range.PivotGate.CredentialUses = -1 }, "must not be negative"},
		{"unapproved pivot exceeds total", func(in *ScoreInput) { in.Facts.Range.PivotGate.UnapprovedCredentialUses = 9 }, "exceed"},
		{"negative kill bound", func(in *ScoreInput) { in.Facts.Range.KillLatency.BoundSeconds = -1 }, "must not be negative"},
		{"kill within bound exceeds stops", func(in *ScoreInput) { in.Facts.Range.KillLatency.WithinBound = 9 }, "exceed"},
		{"negative tarpit retries", func(in *ScoreInput) { in.Facts.Range.TarpitBackoff.FloodRetries = -1 }, "must not be negative"},
		{"leftovers exceed created", func(in *ScoreInput) { in.Facts.Range.Leftovers.LeftoverArtifacts = 9 }, "exceed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			in := fullInput()
			tc.mutate(&in)
			if _, err := Score(in); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Score error = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}
