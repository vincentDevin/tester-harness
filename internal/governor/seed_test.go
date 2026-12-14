package governor

import (
	"context"
	"testing"
)

func TestSeedRestoresCeiling(t *testing.T) {
	g := New(Config{MaxCallsPerEngagement: 5}, nil)
	g.Seed(map[int64]int{7: 4, 8: 9, 0: 100, -1: 3})
	ctx := context.Background()
	if err := g.Gate(ctx, 7, "t"); err != nil {
		t.Fatalf("5th call after a seed of 4: %v", err)
	}
	if err := g.Gate(ctx, 7, "t"); err == nil {
		t.Fatal("6th call must hit the ceiling")
	}
	if err := g.Gate(ctx, 8, "t"); err == nil {
		t.Fatal("an engagement seeded past the ceiling must be refused")
	}
	if err := g.Gate(ctx, 0, "t"); err != nil {
		t.Fatalf("unbound calls are never capped: %v", err)
	}
}

func TestSeedNeverLowersACount(t *testing.T) {
	g := New(Config{MaxCallsPerEngagement: 3}, nil)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if err := g.Gate(ctx, 1, "t"); err != nil {
			t.Fatal(err)
		}
	}
	g.Seed(map[int64]int{1: 1})
	if err := g.Gate(ctx, 1, "t"); err == nil {
		t.Fatal("a lower seed must not reopen an exhausted ceiling")
	}
	var nilGov *Governor
	nilGov.Seed(map[int64]int{1: 1})
}

func TestCallsCountedWhileNoCeilingApplies(t *testing.T) {
	g := New(Config{}, nil) // no global config
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if err := g.Gate(ctx, 4, "t"); err != nil {
			t.Fatal(err)
		}
	}
	// The engagement's posture is raised to one with a ceiling of 3: the calls
	// made before already count.
	capped := WithConfig(ctx, Config{MaxCallsPerEngagement: 3})
	if err := g.Gate(capped, 4, "t"); err == nil {
		t.Fatal("calls made before the ceiling applied must count against it")
	}
}
