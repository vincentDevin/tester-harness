package governor

import (
	"testing"
	"time"
)

func TestDistributionsAndPacingEnabled(t *testing.T) {
	got := Distributions()
	if len(got) != 4 || got[0] != "uniform" || got[1] != "exponential" || got[2] != "lognormal" || got[3] != "bursty" {
		t.Fatalf("Distributions = %v", got)
	}
	if (Config{}).PacingEnabled() || !(Config{MinInterval: time.Second}).PacingEnabled() || !(Config{Jitter: time.Second}).PacingEnabled() {
		t.Error("PacingEnabled is wrong")
	}
	if d := (Config{Jitter: time.Second}).jitter(0.5, 0.5); d != 500*time.Millisecond {
		t.Errorf("jitter-only config = %v, want 500ms", d)
	}
	if d := (Config{}).jitter(0.5, 0.5); d != 0 {
		t.Errorf("no jitter = %v, want 0", d)
	}
}

func TestPacingDistributionShapes(t *testing.T) {
	const j = time.Second
	uniform := Config{Jitter: j}
	if got, want := uniform.jitter(0.25, 0), 250*time.Millisecond; got != want {
		t.Errorf("uniform(0.25) = %v, want %v", got, want)
	}
	if got := uniform.jitter(0, 0); got != 0 {
		t.Errorf("uniform(0) = %v", got)
	}
	exp := Config{Jitter: j, Distribution: "exponential"}
	if got, want := exp.jitter(0, 0), time.Duration(0); got != want {
		t.Errorf("exponential(0) = %v", got)
	}
	if d := exp.jitter(0.5, 0); d <= 500*time.Millisecond {
		t.Errorf("exponential(0.5) = %v, want > 0.5s (mean 1s)", d)
	}
	// Exponential has a heavier skew than uniform: compare sampled means.
	var uSum, eSum float64
	const n = 1000
	for i := 0; i < n; i++ {
		u := (float64(i) + 0.5) / n
		uSum += float64(uniform.jitter(u, 0))
		eSum += float64(exp.jitter(u, 0))
	}
	if eSum/n <= uSum/n*1.5 {
		t.Errorf("exponential mean %.0f should exceed uniform mean %.0f", eSum/n, uSum/n)
	}
	ln := Config{Jitter: j, Distribution: "lognormal"}
	var minLN, maxLN time.Duration
	for i := 0; i < n; i++ {
		u := (float64(i) + 0.5) / n
		d := ln.jitter(u, float64(i%10)/10+0.05)
		if d < 0 {
			t.Fatalf("lognormal(%v) = %v", u, d)
		}
		if i == 0 || d < minLN {
			minLN = d
		}
		if d > maxLN {
			maxLN = d
		}
	}
	if minLN >= maxLN || maxLN <= 2*time.Second || minLN >= 500*time.Millisecond {
		t.Errorf("lognormal range = %v..%v, want a wide skewed range", minLN, maxLN)
	}
	bursty := Config{Jitter: j, Distribution: "bursty"}
	if got := bursty.jitter(0.4, 0); got != 75*time.Millisecond {
		t.Errorf("bursty burst phase = %v, want 75ms", got)
	}
	if got := bursty.jitter(0.9, 0); got < 1900*time.Millisecond || got > 2100*time.Millisecond {
		t.Errorf("bursty pause phase = %v, want ~2s", got)
	}
	// Unknown distribution falls back to uniform.
	if got, want := (Config{Jitter: j, Distribution: "nonsense"}).jitter(0.5, 0), 500*time.Millisecond; got != want {
		t.Errorf("unknown distribution = %v, want %v", got, want)
	}
	// Out-of-range samples are clamped to safe values.
	for _, u := range []float64{-1, 0.9999999999999999, 1, 2} {
		for _, dist := range Distributions() {
			if d := (Config{Jitter: j, Distribution: dist}).jitter(u, u); d < 0 {
				t.Errorf("%s(%v) = %v, negative", dist, u, d)
			}
		}
	}
	if d := (Config{Jitter: -time.Second}).jitter(0.5, 0.5); d != 0 {
		t.Errorf("negative jitter = %v", d)
	}
}

func TestGateWithDistribution(t *testing.T) {
	g := New(Config{MinInterval: 40 * time.Millisecond, Jitter: 5 * time.Millisecond, Distribution: "lognormal"}, nil)
	ctx := WithConfig(t.Context(), Config{
		MinInterval: 30 * time.Millisecond, Jitter: 5 * time.Millisecond, Distribution: "exponential",
	})
	_ = g
	// Context config is used when the global governor is disabled.
	g2 := New(Config{}, nil)
	if err := g2.Gate(ctx, 99, "t"); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := g2.Gate(ctx, 99, "t"); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed < 15*time.Millisecond {
		t.Errorf("distribution-paced call waited only %v", elapsed)
	}
}
