package alerting

// Anomaly detector (Phase G). A second, INDEPENDENT bus subscriber (separate
// from the Dispatcher) that watches the activity stream for two cheap
// behavioural anomalies and publishes a synthesized anomaly_detected event back
// onto the same bus — which the feed renders and the Dispatcher routes to
// OPT-IN webhooks only (see matchesType). Like the Dispatcher it runs a single
// Run goroutine, so all detection state is lock-free (touched only by
// handle/pruneState on that goroutine); its only cross-goroutine call is the
// concurrency-safe bus.Publish.

import (
	"context"
	"math"
	"time"

	"tester-harness/internal/events"

	"go.uber.org/zap"
)

// AnomalyConfig tunes the detector (read from env at the app use-site).
type AnomalyConfig struct {
	RateWindow         time.Duration // current bucket width (default 1m)
	RateBaselineWindow time.Duration // trailing baseline span (default 30m)
	RateMultiplier     float64       // spike factor over the per-window baseline (default 3.0)
	RateFloor          int           // min calls in the current window to fire (default 10)
	ScopeWindow        time.Duration // scope-violation cluster window (default 5m)
	ScopeThreshold     int           // violations-in-window that trip a cluster (default 5)
	Cooldown           time.Duration // per-(metric,key) re-fire suppression (default 10m)
	PruneInterval      time.Duration // state-prune tick (default 1m)
}

func (c AnomalyConfig) withDefaults() AnomalyConfig {
	if c.RateWindow <= 0 {
		c.RateWindow = time.Minute
	}
	if c.RateBaselineWindow <= 0 {
		c.RateBaselineWindow = 30 * time.Minute
	}
	if c.RateBaselineWindow < c.RateWindow {
		c.RateBaselineWindow = c.RateWindow
	}
	if c.RateMultiplier <= 0 {
		c.RateMultiplier = 3.0
	}
	if c.RateFloor <= 0 {
		c.RateFloor = 10
	}
	if c.ScopeWindow <= 0 {
		c.ScopeWindow = 5 * time.Minute
	}
	if c.ScopeThreshold <= 0 {
		c.ScopeThreshold = 5
	}
	if c.Cooldown <= 0 {
		c.Cooldown = 10 * time.Minute
	}
	if c.PruneInterval <= 0 {
		c.PruneInterval = time.Minute
	}
	return c
}

// toolRate is a ring of per-window call counts for one tool: buckets[idx] is the
// current window; the other buckets form the trailing baseline.
type toolRate struct {
	buckets []int
	idx     int
	curWin  int64 // window index (unixNano / RateWindow) of buckets[idx]
}

// AnomalyDetector consumes the bus and emits anomaly_detected events.
type AnomalyDetector struct {
	bus    events.Bus
	cfg    AnomalyConfig
	logger *zap.Logger

	// Touched ONLY by the Run goroutine (handle/pruneState) — no lock.
	rate     map[string]*toolRate   // key = tool_name
	scopeWin map[string][]time.Time // key = conn_id
	cooldown map[string]time.Time   // key = metric|subkey
}

// NewAnomalyDetector builds a detector. A nil bus yields a no-op Run.
func NewAnomalyDetector(bus events.Bus, cfg AnomalyConfig, logger *zap.Logger) *AnomalyDetector {
	if logger == nil {
		logger = zap.NewNop()
	}
	return &AnomalyDetector{
		bus:      bus,
		cfg:      cfg.withDefaults(),
		logger:   logger,
		rate:     make(map[string]*toolRate),
		scopeWin: make(map[string][]time.Time),
		cooldown: make(map[string]time.Time),
	}
}

// Run subscribes to the bus and detects anomalies until ctx is cancelled. Single
// goroutine: detection state is lock-free; the only output is bus.Publish.
func (a *AnomalyDetector) Run(ctx context.Context) {
	if a == nil || a.bus == nil {
		return
	}
	ch, cancel := a.bus.Subscribe(events.Filter{})
	defer cancel()
	t := time.NewTicker(a.cfg.PruneInterval)
	defer t.Stop()
	a.logger.Info("anomaly detector started",
		zap.Float64("rate_multiplier", a.cfg.RateMultiplier),
		zap.Int("rate_floor", a.cfg.RateFloor),
		zap.Int("scope_threshold", a.cfg.ScopeThreshold))

	for {
		select {
		case ev := <-ch:
			a.handle(ev)
		case <-t.C:
			a.pruneState(time.Now())
		case <-ctx.Done():
			return
		}
	}
}

func (a *AnomalyDetector) handle(ev events.ActivityEvent) {
	switch ev.Type {
	case events.TypeAnomalyDetected:
		return // feedback guard: never react to our own (or any) anomaly events
	case events.TypeToolCall:
		if ev.ToolName == "" {
			return
		}
		// Only the terminal half counts; the "running" half shares the id and
		// would double-count every call.
		if ev.Status != events.StatusCompleted && ev.Status != events.StatusFailed {
			return
		}
		if cur, baseline, fire := a.bumpRate(ev.ToolName, time.Now()); fire {
			a.maybeEmit("rate_spike", ev.ToolName, a.rateAnomaly(ev, cur, baseline))
		}
	case events.TypeScopeViolation:
		if ev.ConnID == "" {
			return // global/agent-loop violations don't cluster meaningfully by conn
		}
		if cnt, fire := a.bumpScope(ev.ConnID, time.Now()); fire {
			a.maybeEmit("scope_cluster", ev.ConnID, a.scopeAnomaly(ev, cnt))
		}
	default:
		return
	}
}

// bumpRate records a tool call into the per-tool ring and reports whether the
// current window now constitutes a spike over the trailing baseline.
func (a *AnomalyDetector) bumpRate(tool string, now time.Time) (cur int, baseline float64, fire bool) {
	n := a.nBuckets()
	win := now.UnixNano() / int64(a.cfg.RateWindow)
	tr := a.rate[tool]
	if tr == nil {
		tr = &toolRate{buckets: make([]int, n), curWin: win}
		a.rate[tool] = tr
	}
	a.advanceRate(tr, win, n)
	tr.buckets[tr.idx]++
	cur = tr.buckets[tr.idx]
	sum := 0
	for i, c := range tr.buckets {
		if i != tr.idx {
			sum += c
		}
	}
	baseline = float64(sum) / float64(n-1)
	// Floor stops tiny-count noise; the multiplier needs a real spike vs the
	// trailing norm. A cold tool (baseline 0) is governed by the floor alone — a
	// brand-new tool bursting past the floor is itself anomalous.
	fire = cur >= a.cfg.RateFloor && float64(cur) >= a.cfg.RateMultiplier*baseline
	return cur, baseline, fire
}

func (a *AnomalyDetector) nBuckets() int {
	return max(int(a.cfg.RateBaselineWindow/a.cfg.RateWindow)+1, 2)
}

// advanceRate walks the ring forward to window `win`, zeroing skipped buckets.
func (a *AnomalyDetector) advanceRate(tr *toolRate, win int64, n int) {
	steps := win - tr.curWin
	switch {
	case steps <= 0:
		// same window (or, defensively, an out-of-order earlier event) — keep the
		// current bucket.
	case steps >= int64(n):
		for i := range tr.buckets {
			tr.buckets[i] = 0
		}
		tr.idx = 0
		tr.curWin = win
	default:
		for range steps {
			tr.idx = (tr.idx + 1) % n
			tr.buckets[tr.idx] = 0
		}
		tr.curWin = win
	}
}

// bumpScope records a scope violation for a connection and reports whether the
// trailing window now meets the cluster threshold.
func (a *AnomalyDetector) bumpScope(connID string, now time.Time) (count int, fire bool) {
	cutoff := now.Add(-a.cfg.ScopeWindow)
	win := a.scopeWin[connID]
	kept := win[:0]
	for _, ts := range win {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)
	a.scopeWin[connID] = kept
	return len(kept), len(kept) >= a.cfg.ScopeThreshold
}

// maybeEmit gates on the per-(metric,subkey) cooldown then publishes onto the
// bus. Counting continues regardless, so the baseline stays accurate while the
// EMIT is suppressed — one event per spike episode, not one per call.
func (a *AnomalyDetector) maybeEmit(metric, subkey string, ev events.ActivityEvent) {
	key := metric + "|" + subkey
	now := time.Now()
	if last, hot := a.cooldown[key]; hot && now.Sub(last) < a.cfg.Cooldown {
		return
	}
	a.cooldown[key] = now
	a.bus.Publish(ev)
}

func (a *AnomalyDetector) rateAnomaly(src events.ActivityEvent, cur int, baseline float64) events.ActivityEvent {
	return events.ActivityEvent{
		Type:         events.TypeAnomalyDetected,
		Source:       events.SourceSystem,
		Status:       events.StatusFailed,
		Severity:     "high",
		Title:        "Rate spike: " + src.ToolName,
		ToolName:     src.ToolName,
		ConnID:       src.ConnID,
		EngagementID: src.EngagementID,
		TargetID:     src.TargetID,
		Payload: map[string]any{
			"anomaly":         "rate_spike",
			"metric":          "calls_per_window",
			"observed":        cur,
			"baseline":        math.Round(baseline*100) / 100,
			"multiplier":      a.cfg.RateMultiplier,
			"floor":           a.cfg.RateFloor,
			"window":          a.cfg.RateWindow.String(),
			"baseline_window": a.cfg.RateBaselineWindow.String(),
		},
	}
}

func (a *AnomalyDetector) scopeAnomaly(src events.ActivityEvent, count int) events.ActivityEvent {
	return events.ActivityEvent{
		Type:         events.TypeAnomalyDetected,
		Source:       events.SourceSystem,
		Status:       events.StatusFailed,
		Severity:     "high",
		Title:        "Scope-violation cluster: conn " + shortConn(src.ConnID),
		ConnID:       src.ConnID,
		EngagementID: src.EngagementID,
		TargetID:     src.TargetID,
		Payload: map[string]any{
			"anomaly":   "scope_violation_cluster",
			"metric":    "scope_violations",
			"observed":  count,
			"threshold": a.cfg.ScopeThreshold,
			"window":    a.cfg.ScopeWindow.String(),
		},
	}
}

// pruneState drops stale cooldown + window state so the maps don't grow
// unbounded over a long uptime. Run-goroutine only.
func (a *AnomalyDetector) pruneState(now time.Time) {
	cdCutoff := now.Add(-2 * a.cfg.Cooldown)
	for k, ts := range a.cooldown {
		if ts.Before(cdCutoff) {
			delete(a.cooldown, k)
		}
	}
	scopeCutoff := now.Add(-a.cfg.ScopeWindow)
	for conn, win := range a.scopeWin {
		kept := win[:0]
		for _, ts := range win {
			if ts.After(scopeCutoff) {
				kept = append(kept, ts)
			}
		}
		if len(kept) == 0 {
			delete(a.scopeWin, conn)
		} else {
			a.scopeWin[conn] = kept
		}
	}
	// GC cold tools: advance each ring to now and drop any with no calls left.
	n := a.nBuckets()
	win := now.UnixNano() / int64(a.cfg.RateWindow)
	for tool, tr := range a.rate {
		a.advanceRate(tr, win, n)
		total := 0
		for _, c := range tr.buckets {
			total += c
		}
		if total == 0 {
			delete(a.rate, tool)
		}
	}
}

func shortConn(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}
