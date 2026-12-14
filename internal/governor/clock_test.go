package governor

import (
	"context"
	"sync"
	"testing"
	"time"
)

// Intervals stay well above Windows timer granularity (~15ms) and assertions
// use loose floors/ceilings so wall-clock noise can't flip them.

func TestPostureClocksArePerEngagement(t *testing.T) {
	g := New(Config{}, nil) // no global config: pacing comes from the context
	ctx := WithConfig(context.Background(), Config{MinInterval: 200 * time.Millisecond})

	if err := g.Gate(ctx, 1, "t"); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := g.Gate(ctx, 2, "t"); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 100*time.Millisecond {
		t.Fatalf("engagement 2 waited %v on engagement 1's clock", d)
	}
	start = time.Now()
	if err := g.Gate(ctx, 1, "t"); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d < 100*time.Millisecond {
		t.Fatalf("engagement 1's second call waited only %v, want ~200ms", d)
	}
}

func TestGlobalConfigKeepsOneClock(t *testing.T) {
	g := New(Config{MinInterval: 200 * time.Millisecond}, nil)
	ctx := context.Background()
	if err := g.Gate(ctx, 1, "t"); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := g.Gate(ctx, 2, "t"); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d < 100*time.Millisecond {
		t.Fatalf("global pacing must span engagements; waited only %v", d)
	}
}

func TestConcurrentCallsQueueOneIntervalApart(t *testing.T) {
	g := New(Config{MinInterval: 60 * time.Millisecond}, nil)
	ctx := context.Background()
	const n = 4
	start := time.Now()
	var wg sync.WaitGroup
	done := make([]time.Duration, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if err := g.Gate(ctx, 1, "t"); err != nil {
				t.Error(err)
			}
			done[i] = time.Since(start)
		}(i)
	}
	wg.Wait()
	var last time.Duration
	for _, d := range done {
		if d > last {
			last = d
		}
	}
	// Slots at 0, 60, 120, 180ms: the last caller must wait ~180ms, where an
	// unreserved clock would let the concurrent callers fire together.
	if last < 140*time.Millisecond {
		t.Fatalf("%d concurrent calls finished within %v; want them queued ~60ms apart", n, last)
	}
}

func TestIdleClocksAreEvicted(t *testing.T) {
	g := New(Config{}, nil)
	ctx := WithConfig(context.Background(), Config{MinInterval: 50 * time.Millisecond})
	old := time.Now().Add(-2 * idleEviction)
	g.mu.Lock()
	g.nextSlot[0] = old
	for i := int64(1); i <= evictAbove+5; i++ {
		g.nextSlot[i] = old
	}
	g.mu.Unlock()

	if err := g.Gate(ctx, 1000, "t"); err != nil {
		t.Fatal(err)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, ok := g.nextSlot[0]; !ok {
		t.Error("key 0 (the global clock) must never be evicted")
	}
	if _, ok := g.nextSlot[1000]; !ok {
		t.Error("the active clock must be kept")
	}
	if len(g.nextSlot) != 2 {
		t.Errorf("want only the global and active clocks left, have %d", len(g.nextSlot))
	}
}

func TestFewClocksAreNotEvicted(t *testing.T) {
	g := New(Config{}, nil)
	ctx := WithConfig(context.Background(), Config{MinInterval: 50 * time.Millisecond})
	old := time.Now().Add(-2 * idleEviction)
	g.mu.Lock()
	g.nextSlot[5] = old
	g.mu.Unlock()
	if err := g.Gate(ctx, 6, "t"); err != nil {
		t.Fatal(err)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.nextSlot) != 2 {
		t.Errorf("eviction should only run above %d clocks; have %d", evictAbove, len(g.nextSlot))
	}
}

func TestCeilingRecheckAfterWait(t *testing.T) {
	g := New(Config{MinInterval: 60 * time.Millisecond, MaxCallsPerEngagement: 1}, nil)
	ctx := context.Background()
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs[i] = g.Gate(ctx, 3, "t")
		}(i)
	}
	wg.Wait()
	ok := 0
	for _, err := range errs {
		if err == nil {
			ok++
		}
	}
	if ok != 1 {
		t.Fatalf("ceiling 1 with two concurrent calls admitted %d", ok)
	}
}
