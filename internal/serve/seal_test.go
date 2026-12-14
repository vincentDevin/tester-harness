package serve

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"
)

// fakeSealer scripts SealChain results so the loop/drain glue can be tested
// without Postgres (SealChain's own correctness is covered by the pg tests).
type fakeSealer struct {
	mu     sync.Mutex
	calls  int
	queue  []int // sealed-counts returned in order; exhausts to 0
	failAt int   // when >0, the Nth call returns an error
}

func (f *fakeSealer) SealChain(_ context.Context, _ int) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.failAt > 0 && f.calls == f.failAt {
		return 0, errors.New("seal boom")
	}
	if len(f.queue) == 0 {
		return 0, nil
	}
	n := f.queue[0]
	f.queue = f.queue[1:]
	return n, nil
}

func (f *fakeSealer) numCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func TestSealDrainDrainsInBatches(t *testing.T) {
	// Two full batches then a short one: the drain must keep going while a full
	// batch comes back and stop once fewer than a batch remain.
	f := &fakeSealer{queue: []int{sealBatchSize, sealBatchSize, 3}}
	sealDrain(context.Background(), f, zap.NewNop())
	if f.numCalls() != 3 {
		t.Fatalf("SealChain calls = %d, want 3", f.numCalls())
	}
}

func TestSealDrainStopsOnError(t *testing.T) {
	f := &fakeSealer{failAt: 1}
	sealDrain(context.Background(), f, zap.NewNop())
	if f.numCalls() != 1 {
		t.Fatalf("SealChain calls = %d, want 1 (stop after the error)", f.numCalls())
	}
}

func TestSealDrainNothingPending(t *testing.T) {
	f := &fakeSealer{} // empty queue → first call returns 0 < batch
	sealDrain(context.Background(), f, zap.NewNop())
	if f.numCalls() != 1 {
		t.Fatalf("SealChain calls = %d, want 1", f.numCalls())
	}
}

func TestSealChainLoopSealsOnStartThenTicksAndExits(t *testing.T) {
	f := &fakeSealer{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { sealChainLoop(ctx, f, 10*time.Millisecond, zap.NewNop(), nil); close(done) }()

	time.Sleep(120 * time.Millisecond) // initial seal + several ticks
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("sealChainLoop did not return after ctx cancel")
	}
	if f.numCalls() < 2 {
		t.Fatalf("SealChain calls = %d, want >=2 (initial seal + at least one tick)", f.numCalls())
	}
}

func TestSealChainLoopNilSealerReturns(t *testing.T) {
	done := make(chan struct{})
	go func() { sealChainLoop(context.Background(), nil, time.Second, zap.NewNop(), nil); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("nil-sealer loop should return immediately")
	}
}

func TestResolveSealInterval(t *testing.T) {
	t.Run("default when unset", func(t *testing.T) {
		t.Setenv("HARNESS_SEAL_INTERVAL", "")
		if got := resolveSealInterval(); got != defaultSealInterval {
			t.Fatalf("got %v, want default %v", got, defaultSealInterval)
		}
	})
	t.Run("parses a valid duration", func(t *testing.T) {
		t.Setenv("HARNESS_SEAL_INTERVAL", "12s")
		if got := resolveSealInterval(); got != 12*time.Second {
			t.Fatalf("got %v, want 12s", got)
		}
	})
	t.Run("falls back on an unparseable value", func(t *testing.T) {
		t.Setenv("HARNESS_SEAL_INTERVAL", "not-a-duration")
		if got := resolveSealInterval(); got != defaultSealInterval {
			t.Fatalf("got %v, want default", got)
		}
	})
	t.Run("rejects a non-positive duration", func(t *testing.T) {
		t.Setenv("HARNESS_SEAL_INTERVAL", "0s")
		if got := resolveSealInterval(); got != defaultSealInterval {
			t.Fatalf("got %v, want default", got)
		}
	})
}
