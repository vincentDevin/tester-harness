package alerting

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"tester-harness/internal/events"
)

// fakeBus implements events.Bus and captures Publish calls so tests can drive
// AnomalyDetector.handle/bumpRate directly and assert on what was emitted.
type fakeBus struct {
	published []events.ActivityEvent
}

func (f *fakeBus) Publish(ev events.ActivityEvent) { f.published = append(f.published, ev) }
func (f *fakeBus) Subscribe(events.Filter) (<-chan events.ActivityEvent, func()) {
	return make(chan events.ActivityEvent), func() {}
}
func (f *fakeBus) Recent(events.Filter) []events.ActivityEvent { return nil }

func newTestDetector(cfg AnomalyConfig) (*AnomalyDetector, *fakeBus) {
	fb := &fakeBus{}
	return NewAnomalyDetector(fb, cfg, nil), fb
}

func toolCall(status string) events.ActivityEvent {
	return events.ActivityEvent{Type: events.TypeToolCall, ToolName: "nmap", Status: status}
}

// TestRateSpikeOverBaseline drives bumpRate directly with a controlled clock so
// the multiplier-over-baseline logic (not just the floor) is exercised.
func TestRateSpikeOverBaseline(t *testing.T) {
	d, _ := newTestDetector(AnomalyConfig{
		RateWindow:         time.Minute,
		RateBaselineWindow: 3 * time.Minute,
		RateMultiplier:     3,
		RateFloor:          3,
		Cooldown:           time.Hour,
	})
	base := time.Unix(1_700_000_000, 0)
	// Seed 3 trailing windows with 2 calls each → baseline 2/window.
	for w := range 3 {
		ts := base.Add(time.Duration(w) * time.Minute)
		d.bumpRate("nmap", ts)
		d.bumpRate("nmap", ts)
	}
	cur := base.Add(3 * time.Minute)
	// Calls 1..5 in the current window: below 3*2=6 → must not fire.
	for i := range 5 {
		if _, _, fire := d.bumpRate("nmap", cur); fire {
			t.Fatalf("fired at call %d (below multiplier*baseline 6)", i+1)
		}
	}
	// 6th call: 6 >= 6 and >= floor 3 → fire.
	if _, _, fire := d.bumpRate("nmap", cur); !fire {
		t.Fatal("expected spike to fire at 6 calls over baseline 2")
	}
}

// TestRateFloorSuppressesSmallCounts: a cold tool (baseline 0) only fires once
// the floor is met, even though the multiplier test is trivially true.
func TestRateFloorSuppressesSmallCounts(t *testing.T) {
	d, _ := newTestDetector(AnomalyConfig{RateFloor: 10, RateMultiplier: 3, Cooldown: time.Hour})
	now := time.Unix(1_700_000_000, 0)
	for i := range 9 {
		if _, _, fire := d.bumpRate("x", now); fire {
			t.Fatalf("fired at %d calls, below floor 10", i+1)
		}
	}
	if _, _, fire := d.bumpRate("x", now); !fire {
		t.Fatal("expected fire at the floor (10)")
	}
}

// TestRateCooldownNoRefire: one spike episode emits exactly one event despite
// many qualifying calls, because the cooldown gates the emit (not the counting).
func TestRateCooldownNoRefire(t *testing.T) {
	d, fb := newTestDetector(AnomalyConfig{RateFloor: 3, RateMultiplier: 1, Cooldown: time.Hour})
	for range 10 {
		d.handle(toolCall(events.StatusCompleted))
	}
	if len(fb.published) != 1 {
		t.Fatalf("want exactly 1 anomaly (cooldown), got %d", len(fb.published))
	}
	if fb.published[0].Type != events.TypeAnomalyDetected ||
		fb.published[0].Payload["anomaly"] != "rate_spike" {
		t.Fatalf("unexpected emitted event: %+v", fb.published[0])
	}
}

func TestScopeClusterFires(t *testing.T) {
	d, fb := newTestDetector(AnomalyConfig{ScopeThreshold: 5, ScopeWindow: 5 * time.Minute, Cooldown: time.Hour})
	for range 5 {
		d.handle(events.ActivityEvent{Type: events.TypeScopeViolation, ConnID: "c1"})
	}
	if len(fb.published) != 1 {
		t.Fatalf("want 1 cluster anomaly, got %d", len(fb.published))
	}
	got := fb.published[0]
	if got.Payload["anomaly"] != "scope_violation_cluster" || got.ConnID != "c1" {
		t.Fatalf("unexpected scope anomaly: %+v", got)
	}
	if got.Payload["observed"] != 5 {
		t.Fatalf("want observed=5, got %v", got.Payload["observed"])
	}
}

func TestScopeBelowThreshold(t *testing.T) {
	d, fb := newTestDetector(AnomalyConfig{ScopeThreshold: 5, ScopeWindow: 5 * time.Minute})
	for range 4 {
		d.handle(events.ActivityEvent{Type: events.TypeScopeViolation, ConnID: "c1"})
	}
	if len(fb.published) != 0 {
		t.Fatalf("want 0 anomalies below threshold, got %d", len(fb.published))
	}
}

func TestScopeEmptyConnIgnored(t *testing.T) {
	d, fb := newTestDetector(AnomalyConfig{ScopeThreshold: 5, ScopeWindow: 5 * time.Minute})
	for range 6 {
		d.handle(events.ActivityEvent{Type: events.TypeScopeViolation, ConnID: ""})
	}
	if len(fb.published) != 0 {
		t.Fatalf("empty conn_id must not cluster, got %d", len(fb.published))
	}
	if len(d.scopeWin) != 0 {
		t.Fatalf("empty conn_id must not populate scope state, got %d keys", len(d.scopeWin))
	}
}

// TestFeedbackGuard: ingesting our own anomaly_detected is a no-op (no emit, no
// state mutation) — prevents self-amplification.
func TestFeedbackGuard(t *testing.T) {
	d, fb := newTestDetector(AnomalyConfig{})
	d.handle(events.ActivityEvent{Type: events.TypeAnomalyDetected, ToolName: "x", ConnID: "c1"})
	if len(fb.published) != 0 {
		t.Fatalf("anomaly_detected must not re-emit, got %d", len(fb.published))
	}
	if len(d.rate) != 0 || len(d.scopeWin) != 0 {
		t.Fatal("anomaly_detected must not mutate detection state")
	}
}

// TestRunningHalfIgnored: the "running" half of a tool_call must not count.
func TestRunningHalfIgnored(t *testing.T) {
	d, fb := newTestDetector(AnomalyConfig{RateFloor: 3, RateMultiplier: 1, Cooldown: time.Hour})
	for range 10 {
		d.handle(toolCall(events.StatusRunning))
	}
	if len(fb.published) != 0 {
		t.Fatalf("running halves must not trip a spike, got %d", len(fb.published))
	}
	if len(d.rate) != 0 {
		t.Fatal("running halves must not create a rate ring")
	}
}

// chanBus is a Bus whose subscription channel the test drives directly.
type chanBus struct {
	ch         chan events.ActivityEvent
	published  chan events.ActivityEvent
	subscribed atomic.Bool
	released   atomic.Bool
}

func newChanBus() *chanBus {
	return &chanBus{ch: make(chan events.ActivityEvent), published: make(chan events.ActivityEvent, 64)}
}

func (b *chanBus) Publish(ev events.ActivityEvent) { b.published <- ev }
func (b *chanBus) Subscribe(events.Filter) (<-chan events.ActivityEvent, func()) {
	b.subscribed.Store(true)
	return b.ch, func() { b.released.Store(true) }
}
func (b *chanBus) Recent(events.Filter) []events.ActivityEvent { return nil }

func TestAnomalyConfigDefaults(t *testing.T) {
	t.Parallel()
	want := AnomalyConfig{
		RateWindow:         time.Minute,
		RateBaselineWindow: 30 * time.Minute,
		RateMultiplier:     3.0,
		RateFloor:          10,
		ScopeWindow:        5 * time.Minute,
		ScopeThreshold:     5,
		Cooldown:           10 * time.Minute,
		PruneInterval:      time.Minute,
	}
	if got := (AnomalyConfig{}).withDefaults(); got != want {
		t.Errorf("defaults = %+v, want %+v", got, want)
	}
	// A baseline shorter than one window is widened to one window.
	got := AnomalyConfig{RateWindow: 10 * time.Minute, RateBaselineWindow: time.Minute}.withDefaults()
	if got.RateBaselineWindow != 10*time.Minute {
		t.Errorf("baseline = %s, want 10m", got.RateBaselineWindow)
	}
	d, _ := newTestDetector(AnomalyConfig{RateWindow: time.Minute, RateBaselineWindow: time.Minute})
	if n := d.nBuckets(); n != 2 {
		t.Errorf("nBuckets = %d, want the minimum 2", n)
	}
}

func TestAnomalyRunNilGuards(t *testing.T) {
	t.Parallel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		var nilA *AnomalyDetector
		nilA.Run(context.Background())
		NewAnomalyDetector(nil, AnomalyConfig{}, nil).Run(context.Background())
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("nil-guard anomaly Run did not return")
	}
}

func TestAnomalyRunPublishesAndReleases(t *testing.T) {
	t.Parallel()
	bus := newChanBus()
	a := NewAnomalyDetector(bus, AnomalyConfig{ScopeThreshold: 3, Cooldown: time.Hour, PruneInterval: time.Millisecond}, nil)
	stop := startRun(t, a.Run)

	// Violations spread across several prune ticks still cluster: pruning must
	// keep in-window state.
	for i := range 3 {
		if i > 0 {
			for start := time.Now(); time.Since(start) < 3*time.Millisecond; {
				bus.ch <- events.ActivityEvent{Type: events.TypeObjectiveAdded}
			}
		}
		bus.ch <- events.ActivityEvent{Type: events.TypeScopeViolation, ConnID: "conn-0123456789", EngagementID: 4}
	}
	select {
	case ev := <-bus.published:
		if ev.Title != "Scope-violation cluster: conn conn-012" || ev.EngagementID != 4 {
			t.Errorf("unexpected anomaly: %+v", ev)
		}
		if ev.Payload["threshold"] != 3 || ev.Payload["window"] != "5m0s" {
			t.Errorf("unexpected payload: %v", ev.Payload)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no anomaly published")
	}

	stop()
	if !bus.released.Load() {
		t.Error("Run did not release its subscription")
	}
}

func TestAnomalyHandleIgnores(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		ev   events.ActivityEvent
	}{
		{"tool call without tool", events.ActivityEvent{Type: events.TypeToolCall, Status: events.StatusCompleted}},
		{"unrelated type", events.ActivityEvent{Type: events.TypeObjectiveAdded, ToolName: "nmap", ConnID: "c1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d, fb := newTestDetector(AnomalyConfig{RateFloor: 1, RateMultiplier: 1, ScopeThreshold: 1})
			d.handle(tc.ev)
			if len(fb.published) != 0 || len(d.rate) != 0 || len(d.scopeWin) != 0 {
				t.Errorf("event touched detector state: published=%d rate=%d scope=%d",
					len(fb.published), len(d.rate), len(d.scopeWin))
			}
		})
	}
}

func TestRateAnomalyEvent(t *testing.T) {
	t.Parallel()
	d, fb := newTestDetector(AnomalyConfig{RateFloor: 3, RateMultiplier: 1, Cooldown: time.Hour})
	for range 3 {
		d.handle(events.ActivityEvent{Type: events.TypeToolCall, Status: events.StatusFailed,
			ToolName: "nmap", ConnID: "c1", EngagementID: 9, TargetID: "t1"})
	}
	if len(fb.published) != 1 {
		t.Fatalf("published %d anomalies, want 1", len(fb.published))
	}
	ev := fb.published[0]
	if ev.Title != "Rate spike: nmap" || ev.Severity != "high" || ev.ToolName != "nmap" ||
		ev.ConnID != "c1" || ev.EngagementID != 9 || ev.TargetID != "t1" {
		t.Errorf("unexpected anomaly: %+v", ev)
	}
	for k, want := range map[string]any{
		"observed": 3, "baseline": 0.0, "floor": 3, "multiplier": 1.0,
		"window": "1m0s", "baseline_window": "30m0s", "metric": "calls_per_window",
	} {
		if ev.Payload[k] != want {
			t.Errorf("payload[%s] = %v (%T), want %v", k, ev.Payload[k], ev.Payload[k], want)
		}
	}
}

func TestAnomalyCooldownExpiryRefires(t *testing.T) {
	t.Parallel()
	d, fb := newTestDetector(AnomalyConfig{RateFloor: 3, RateMultiplier: 1, Cooldown: time.Hour})
	for range 4 {
		d.handle(toolCall(events.StatusCompleted))
	}
	if len(fb.published) != 1 {
		t.Fatalf("published %d before expiry, want 1", len(fb.published))
	}
	d.cooldown["rate_spike|nmap"] = time.Now().Add(-2 * time.Hour)
	d.handle(toolCall(events.StatusCompleted))
	if len(fb.published) != 2 {
		t.Fatalf("published %d after cooldown expiry, want 2", len(fb.published))
	}
}

func TestRateRingAdvance(t *testing.T) {
	t.Parallel()
	d, _ := newTestDetector(AnomalyConfig{RateWindow: time.Minute, RateBaselineWindow: 3 * time.Minute, RateFloor: 100})
	base := time.Unix(1_700_000_000, 0)
	for range 3 {
		d.bumpRate("nmap", base)
	}
	// Two windows later: the old bucket is baseline, spread over n-1 = 3 buckets.
	cur, baseline, _ := d.bumpRate("nmap", base.Add(2*time.Minute))
	if cur != 1 || baseline != 1 {
		t.Errorf("after skip: cur=%d baseline=%v, want 1, 1", cur, baseline)
	}
	// Past the whole ring: everything resets.
	cur, baseline, _ = d.bumpRate("nmap", base.Add(10*time.Minute))
	if cur != 1 || baseline != 0 {
		t.Errorf("after reset: cur=%d baseline=%v, want 1, 0", cur, baseline)
	}
	// An out-of-order earlier event counts in the current bucket.
	if cur, _, _ = d.bumpRate("nmap", base.Add(9*time.Minute)); cur != 2 {
		t.Errorf("out-of-order event: cur=%d, want 2", cur)
	}
}

func TestAnomalyPruneState(t *testing.T) {
	t.Parallel()
	d, _ := newTestDetector(AnomalyConfig{
		RateWindow: time.Minute, RateBaselineWindow: 3 * time.Minute,
		ScopeWindow: time.Minute, Cooldown: time.Minute, RateFloor: 100,
	})
	now := time.Unix(1_700_000_000, 0)
	d.cooldown["old"] = now.Add(-3 * time.Minute)
	d.cooldown["fresh"] = now.Add(-30 * time.Second)
	d.scopeWin["gone"] = []time.Time{now.Add(-2 * time.Minute)}
	d.scopeWin["mixed"] = []time.Time{now.Add(-2 * time.Minute), now.Add(-time.Second)}
	d.bumpRate("cold", now.Add(-10*time.Minute))
	d.bumpRate("warm", now.Add(-time.Minute))

	d.pruneState(now)

	if _, ok := d.cooldown["old"]; ok {
		t.Error("stale cooldown kept")
	}
	if _, ok := d.cooldown["fresh"]; !ok {
		t.Error("live cooldown pruned")
	}
	if _, ok := d.scopeWin["gone"]; ok {
		t.Error("empty scope window kept")
	}
	if n := len(d.scopeWin["mixed"]); n != 1 {
		t.Errorf("mixed scope window holds %d, want 1", n)
	}
	if _, ok := d.rate["cold"]; ok {
		t.Error("cold tool ring kept")
	}
	if tr, ok := d.rate["warm"]; !ok {
		t.Error("warm tool ring pruned")
	} else if tr.buckets[tr.idx] != 0 {
		t.Error("warm ring not advanced to the current window")
	}
}

func TestShortConn(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ in, want string }{
		{"", ""}, {"abc", "abc"}, {"01234567", "01234567"}, {"0123456789", "01234567"},
	} {
		if got := shortConn(tc.in); got != tc.want {
			t.Errorf("shortConn(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
