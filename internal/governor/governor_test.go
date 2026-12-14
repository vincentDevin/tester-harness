package governor

import (
	"context"
	"testing"
	"time"
)

func TestZeroConfigDisabled(t *testing.T) {
	g := New(Config{}, nil)
	if g.Enabled() {
		t.Fatal("zero config should be disabled")
	}
	if err := g.Gate(context.Background(), 1, "nmap"); err != nil {
		t.Fatalf("Gate: %v", err)
	}
}

func TestNilGovernor(t *testing.T) {
	var g *Governor
	if g.Enabled() {
		t.Fatal("nil governor should be disabled")
	}
	if err := g.Gate(context.Background(), 1, "nmap"); err != nil {
		t.Fatalf("Gate: %v", err)
	}
}

func TestCeiling(t *testing.T) {
	g := New(Config{MaxCallsPerEngagement: 2}, nil)
	if !g.Enabled() {
		t.Fatal("expected enabled")
	}
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		if err := g.Gate(ctx, 7, "t"); err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	if err := g.Gate(ctx, 7, "t"); err == nil {
		t.Fatal("third call should be rejected")
	}
	if err := g.Gate(ctx, 8, "t"); err != nil {
		t.Fatalf("other engagement: %v", err)
	}
	for i := 0; i < 5; i++ {
		if err := g.Gate(ctx, 0, "t"); err != nil {
			t.Fatalf("engagement 0 must not be capped: %v", err)
		}
	}
}

func TestPacingAndJitter(t *testing.T) {
	// MinInterval is set well above typical OS timer granularity — Windows CI
	// clocks round to ~15ms, so a sub-granularity interval (e.g. 2ms) can be
	// exceeded just by the gap between the two calls, zeroing the wait and making
	// the test flake. With a 50ms interval the second back-to-back call is
	// guaranteed to still be inside the window and must wait; the assertion floor
	// is kept comfortably below MinInterval to stay robust against wall-clock noise.
	g := New(Config{MinInterval: 50 * time.Millisecond, Jitter: 10 * time.Millisecond}, nil)
	ctx := context.Background()
	if err := g.Gate(ctx, 1, "t"); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := g.Gate(ctx, 1, "t"); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed < 20*time.Millisecond {
		t.Fatalf("expected pacing delay >= 20ms, got %v", elapsed)
	}
}

func TestContextCancelled(t *testing.T) {
	g := New(Config{MinInterval: time.Hour}, nil)
	if err := g.Gate(context.Background(), 1, "t"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	if err := g.Gate(ctx, 1, "t"); err == nil {
		t.Fatal("expected error on cancelled ctx")
	}
	if time.Since(start) > time.Second {
		t.Fatal("took too long")
	}

	ctx2, cancel2 := context.WithCancel(context.Background())
	go func() { time.Sleep(5 * time.Millisecond); cancel2() }()
	start = time.Now()
	if err := g.Gate(ctx2, 1, "t"); err == nil {
		t.Fatal("expected error when cancelled during wait")
	}
	if time.Since(start) > time.Second {
		t.Fatal("took too long")
	}
}
