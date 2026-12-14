package valdrift

import "testing"

func r(tech, box string, v Verdict, lat int64) Result {
	return Result{TechniqueID: tech, Box: box, ATTCK: "T1071", Verdict: v, LatencyMS: lat}
}

func TestCompareClassifies(t *testing.T) {
	prev := []Result{
		r("beacon", "web-01", Detected, 1000),
		r("cron", "web-01", Missed, 0),
		r("slow", "web-01", Detected, 1000),
		r("steady", "web-01", Detected, 1000),
		r("gone-unknown", "web-01", Detected, 1000),
	}
	cur := []Result{
		r("beacon", "web-01", Missed, 0),      // regression
		r("cron", "web-01", Detected, 500),    // improvement
		r("slow", "web-01", Detected, 6000),   // slower (+5000 >= 2000)
		r("steady", "web-01", Detected, 1100), // unchanged (+100 < 2000)
		r("gone-unknown", "web-01", Unknown, 0),
		r("fresh", "web-02", Detected, 100), // new baseline
		r("broke", "web-01", Errored, 0),    // not assessable
	}
	got := map[string]Drift{}
	for _, d := range Compare(prev, cur, 2000) {
		got[d.TechniqueID] = d
	}
	want := map[string]Change{
		"beacon": Regression, "cron": Improvement, "slow": Slower,
		"steady": Unchanged, "gone-unknown": NotAssessable, "fresh": NewBaseline, "broke": NotAssessable,
	}
	for tech, wc := range want {
		if got[tech].Change != wc {
			t.Errorf("%s: change = %q, want %q (prev=%q cur=%q)", tech, got[tech].Change, wc, got[tech].Previous, got[tech].Current)
		}
	}
	if got["slow"].LatencyDeltaMS != 5000 {
		t.Errorf("slow latency delta = %d, want 5000", got["slow"].LatencyDeltaMS)
	}
}

func TestCompareIsOrderedAndDeterministic(t *testing.T) {
	cur := []Result{r("b", "2", Detected, 1), r("a", "2", Detected, 1), r("b", "1", Detected, 1)}
	got := Compare(nil, cur, 0)
	if len(got) != 3 || got[0].TechniqueID != "a" || got[1].Box != "1" || got[2].Box != "2" {
		t.Errorf("not ordered by (technique, box): %+v", got)
	}
	// All new baselines (no previous).
	for _, d := range got {
		if d.Change != NewBaseline {
			t.Errorf("want new_baseline, got %q", d.Change)
		}
	}
}

func TestSlowerDisabledWithoutThreshold(t *testing.T) {
	prev := []Result{r("x", "b", Detected, 100)}
	cur := []Result{r("x", "b", Detected, 99999)}
	if d := Compare(prev, cur, 0); d[0].Change != Unchanged {
		t.Errorf("threshold 0 should disable Slower, got %q", d[0].Change)
	}
}

func TestRegressions(t *testing.T) {
	drifts := []Drift{
		{TechniqueID: "a", Change: Regression},
		{TechniqueID: "b", Change: Improvement},
		{TechniqueID: "c", Change: Regression},
	}
	if got := Regressions(drifts); len(got) != 2 || got[0].TechniqueID != "a" || got[1].TechniqueID != "c" {
		t.Errorf("Regressions = %+v", got)
	}
	if Regressions(nil) != nil {
		t.Error("Regressions(nil) should be nil")
	}
}
