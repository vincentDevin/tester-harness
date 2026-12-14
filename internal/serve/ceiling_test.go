package serve

import (
	"context"
	"errors"
	"tester-harness/internal/mcp"
	"testing"

	"go.uber.org/zap"

	"tester-harness/internal/governor"
)

type fakeCounter struct {
	counts  map[int64]int
	err     error
	exclude []string
}

func (f *fakeCounter) ToolCallCounts(_ context.Context, exclude []string) (map[int64]int, error) {
	f.exclude = exclude
	return f.counts, f.err
}

func TestSeedGovernor(t *testing.T) {
	ctx := context.Background()
	gov := governor.New(governor.Config{MaxCallsPerEngagement: 2}, nil)
	fc := &fakeCounter{counts: map[int64]int{5: 2}}
	seedGovernor(ctx, fc, gov, zap.NewNop())
	if err := gov.Gate(ctx, 5, "t"); err == nil {
		t.Fatal("a restored count at the ceiling must refuse the next call")
	}
	if len(fc.exclude) != len(mcp.BuiltinToolNames()) {
		t.Errorf("control-plane tools must be excluded; got %d names", len(fc.exclude))
	}

	fresh := governor.New(governor.Config{MaxCallsPerEngagement: 2}, nil)
	seedGovernor(ctx, &fakeCounter{err: errors.New("db down")}, fresh, zap.NewNop())
	if err := fresh.Gate(ctx, 5, "t"); err != nil {
		t.Fatalf("a failed restore starts from zero: %v", err)
	}
	seedGovernor(ctx, nil, fresh, zap.NewNop())
	seedGovernor(ctx, fc, nil, zap.NewNop())
}
