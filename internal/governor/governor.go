// Package governor implements a containment / "low-and-slow" governor applied
// before every tool execution. It provides two independent, default-off
// controls: pacing (a minimum interval between tool calls plus random jitter)
// and a per-engagement tool-call ceiling.
package governor

import (
	"context"
	"fmt"
	"math"
	"math/rand"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"
)

// Config tunes the governor. The zero value disables every control.
type Config struct {
	// MinInterval is the minimum spacing between consecutive tool calls; 0 = no pacing.
	MinInterval time.Duration
	// Jitter is the scale of the random delay added to each wait; 0 = none.
	// Its shape follows Distribution.
	Jitter time.Duration
	// Distribution selects the delay distribution: uniform (default),
	// exponential, lognormal or bursty. Skewed distributions break cadence
	// regularity rather than only lowering the rate.
	Distribution string
	// MaxCallsPerEngagement is the hard ceiling of tool calls per engagement id; 0 = unlimited.
	MaxCallsPerEngagement int
}

// Distributions lists the pacing delay distributions.
func Distributions() []string {
	return []string{"uniform", "exponential", "lognormal", "bursty"}
}

// PacingEnabled reports whether an interval or jitter is configured.
func (c Config) PacingEnabled() bool { return c.MinInterval > 0 || c.Jitter > 0 }

// jitter returns the delay for the given uniform samples in [0,1). The result
// is never negative and is zero when Jitter is not set.
func (c Config) jitter(u1, u2 float64) time.Duration {
	if c.Jitter <= 0 {
		return 0
	}
	if u1 < 0 {
		u1 = 0
	}
	if u1 >= 1 {
		u1 = math.Nextafter(1, 0)
	}
	if u2 < 0 {
		u2 = 0
	}
	if u2 >= 1 {
		u2 = math.Nextafter(1, 0)
	}
	j := float64(c.Jitter)
	var factor float64
	switch strings.ToLower(strings.TrimSpace(c.Distribution)) {
	case "exponential":
		factor = -math.Log(1 - u1)
	case "lognormal":
		z := math.Sqrt(-2*math.Log(1-u1)) * math.Cos(2*math.Pi*u2)
		if z > 2 {
			z = 2
		} else if z < -2 {
			z = -2
		}
		factor = math.Exp(0.7 * z)
	case "bursty":
		if u1 < 0.8 {
			factor = (u1 / 0.8) * 0.15
		} else {
			factor = 1 + 2*((u1-0.8)/0.2)
		}
	default:
		factor = u1
	}
	delay := time.Duration(factor * j)
	if delay < 0 {
		return 0
	}
	return delay
}

// Governor paces tool calls and enforces a per-engagement call ceiling. It is
// safe for concurrent use.
type Governor struct {
	cfg    Config
	logger *zap.Logger

	mu sync.Mutex
	// nextSlot is, per pacing clock, the time the most recently admitted call
	// fires (possibly in the future while calls queue). See clockKey.
	nextSlot map[int64]time.Time
	counts   map[int64]int
}

// idleEviction drops per-engagement pacing clocks untouched this long once
// there are more than evictAbove of them. Posture intervals are seconds, so
// an evicted clock paces exactly like a fresh one.
const (
	idleEviction = 10 * time.Minute
	evictAbove   = 64
)

// New builds a Governor from cfg. A nil logger is replaced with zap.NewNop().
func New(cfg Config, logger *zap.Logger) *Governor {
	if logger == nil {
		logger = zap.NewNop()
	}
	return &Governor{cfg: cfg, logger: logger, nextSlot: make(map[int64]time.Time), counts: make(map[int64]int)}
}

// Enabled reports whether any control is active. A nil Governor is disabled.
func (g *Governor) Enabled() bool {
	if g == nil {
		return false
	}
	return g.cfg.MinInterval > 0 || g.cfg.Jitter > 0 || g.cfg.MaxCallsPerEngagement > 0
}

// Gate must be called once before each tool execution. It first enforces the
// per-engagement ceiling (so a rejected call never blocks), then reserves the
// call's slot on its pacing clock and waits for it, returning ctx.Err() if the
// context is cancelled during the wait. Reserving under the lock makes
// concurrent calls on one clock queue an interval apart instead of firing
// together. Every admitted call increments its engagement's counter.
func (g *Governor) Gate(ctx context.Context, engagementID int64, toolName string) error {
	if g == nil {
		return nil
	}
	cfg := g.effectiveConfig(ctx)
	if !cfg.enabled() {
		g.mu.Lock()
		g.record(engagementID)
		g.mu.Unlock()
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	capped := cfg.MaxCallsPerEngagement > 0 && engagementID > 0
	key := g.clockKey(engagementID)

	g.mu.Lock()
	if capped && g.counts[engagementID] >= cfg.MaxCallsPerEngagement {
		n := g.counts[engagementID]
		g.mu.Unlock()
		g.logger.Warn("governor: engagement tool-call ceiling reached",
			zap.Int64("engagement_id", engagementID),
			zap.String("tool", toolName),
			zap.Int("calls", n),
			zap.Int("max", cfg.MaxCallsPerEngagement))
		return fmt.Errorf("governor: engagement %d reached tool-call ceiling (%d)", engagementID, cfg.MaxCallsPerEngagement)
	}
	now := time.Now()
	slot := now
	if cfg.MinInterval > 0 {
		if last, ok := g.nextSlot[key]; ok {
			if earliest := last.Add(cfg.MinInterval); earliest.After(slot) {
				slot = earliest
			}
		}
		if cfg.Jitter > 0 {
			//nolint:gosec // G404: pacing jitter, not a security value
			slot = slot.Add(cfg.jitter(rand.Float64(), rand.Float64()))
		}
		g.nextSlot[key] = slot
		g.evictIdle(now)
	}
	g.mu.Unlock()

	if wait := time.Until(slot); wait > 0 {
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	if capped && g.counts[engagementID] >= cfg.MaxCallsPerEngagement {
		return fmt.Errorf("governor: engagement %d reached tool-call ceiling (%d)", engagementID, cfg.MaxCallsPerEngagement)
	}
	g.record(engagementID)
	return nil
}

// record counts an admitted call against its engagement. Every gated call is
// counted, whether or not a ceiling applied when it was made, so a posture
// raised mid-engagement and a restart (see Seed) both see the engagement's
// true call count. Caller holds g.mu.
func (g *Governor) record(engagementID int64) {
	if engagementID > 0 {
		g.counts[engagementID]++
	}
}

// Seed restores per-engagement call counts, e.g. from the activity log at
// startup, so the ceiling survives a restart. A seeded count never lowers one
// already recorded in this process.
func (g *Governor) Seed(counts map[int64]int) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for id, n := range counts {
		if id > 0 && n > g.counts[id] {
			g.counts[id] = n
		}
	}
}

// clockKey picks the pacing clock for a call. A globally-configured governor
// keeps one server-wide clock (key 0). A per-call posture paces each
// engagement on its own clock, so one engagement's traffic never delays
// another's; unbound calls share key 0.
func (g *Governor) clockKey(engagementID int64) int64 {
	if g.cfg.enabled() {
		return 0
	}
	return engagementID
}

// evictIdle drops idle per-engagement clocks. Key 0 is kept: it may carry a
// global interval longer than idleEviction. Caller holds g.mu.
func (g *Governor) evictIdle(now time.Time) {
	if len(g.nextSlot) <= evictAbove {
		return
	}
	for k, slot := range g.nextSlot {
		if k != 0 && now.Sub(slot) > idleEviction {
			delete(g.nextSlot, k)
		}
	}
}

// effectiveConfig resolves the Config for a single call. A globally-configured
// governor (from HARNESS_OPSEC or raw HARNESS_PACE_*) supersedes any per-call
// posture; otherwise the context-bound posture config (if any) applies.
func (g *Governor) effectiveConfig(ctx context.Context) Config {
	if g == nil {
		return Config{}
	}
	if g.cfg.enabled() {
		return g.cfg
	}
	return configFromContext(ctx)
}
