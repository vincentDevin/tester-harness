package serve

import (
	"context"
	"errors"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	pgdb "tester-harness/internal/database/postgres"
)

type fakeCheckpointer struct {
	every time.Duration
	out   *pgdb.ChainCheckpoint
	err   error
}

func (f *fakeCheckpointer) WriteCheckpoint(_ context.Context, _ pgdb.InstanceSigner, every time.Duration, _ time.Time) (*pgdb.ChainCheckpoint, error) {
	f.every = every
	return f.out, f.err
}

// The writer logs a checkpoint it signs and a failure, but not a failure of a
// pass that was being stopped.
func TestCheckpointerLogs(t *testing.T) {
	core, logs := observer.New(zap.InfoLevel)
	store := &fakeCheckpointer{out: &pgdb.ChainCheckpoint{RowID: 7, KeyID: "k"}}
	c := checkpointer{store: store, every: time.Minute, log: zap.New(core)}

	c.write(context.Background())
	store.out, store.err = nil, errors.New("down")
	c.write(context.Background())
	stopped, cancel := context.WithCancel(context.Background())
	cancel()
	c.write(stopped)
	store.err = nil
	c.write(context.Background())

	var msgs []string
	for _, e := range logs.All() {
		msgs = append(msgs, e.Message)
	}
	if want := []string{"Signed a chain checkpoint", "chain checkpoint failed"}; len(msgs) != 2 || msgs[0] != want[0] || msgs[1] != want[1] {
		t.Errorf("logged %q, want %q", msgs, want)
	}
	if store.every != time.Minute {
		t.Errorf("interval passed = %v", store.every)
	}
}

func TestSealChainLoopRunsItsHookAfterEachPass(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	passes := make(chan struct{}, 8)
	done := make(chan struct{})
	go func() {
		sealChainLoop(ctx, &fakeSealer{}, 5*time.Millisecond, zap.NewNop(), func(context.Context) { passes <- struct{}{} })
		close(done)
	}()
	for range 2 {
		select {
		case <-passes:
		case <-time.After(10 * time.Second):
			t.Fatal("the hook did not run after a pass")
		}
	}
	cancel()
	<-done
}

func TestResolveCheckpointInterval(t *testing.T) {
	for raw, want := range map[string]time.Duration{"": defaultCheckpointInterval, "90s": 90 * time.Second, "soon": defaultCheckpointInterval, "-1m": defaultCheckpointInterval} {
		t.Setenv("HARNESS_CHECKPOINT_INTERVAL", raw)
		if got := resolveCheckpointInterval(); got != want {
			t.Errorf("HARNESS_CHECKPOINT_INTERVAL=%q: %v, want %v", raw, got, want)
		}
	}
}

type fakeOutbox struct {
	pending   []pgdb.ChainCheckpoint
	listErr   error
	markErr   error
	delivered []int64
}

func (f *fakeOutbox) UndeliveredCheckpoints(context.Context, int) ([]pgdb.ChainCheckpoint, error) {
	return f.pending, f.listErr
}

func (f *fakeOutbox) MarkCheckpointDelivered(_ context.Context, id int64, _ time.Time) error {
	if f.markErr != nil {
		return f.markErr
	}
	f.delivered = append(f.delivered, id)
	return nil
}

// Checkpoints are delivered oldest first and marked; a refusal stops the pass
// and is retried only after witnessRetry.
func TestCheckpointWitness(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	box := &fakeOutbox{pending: []pgdb.ChainCheckpoint{{ID: 1}, {ID: 2}, {ID: 3}}}
	var offered []int64
	accept := map[int64]bool{1: true, 2: true}
	subscribed := false
	w := &checkpointWitness{store: box, log: zap.New(core), ready: func() bool { return subscribed }, deliver: func(c pgdb.ChainCheckpoint) bool {
		offered = append(offered, c.ID)
		return accept[c.ID]
	}}

	// With no target subscribed, checkpoints wait and nothing backs off.
	w.run(context.Background())
	if len(offered) != 0 || !w.retryAt.IsZero() {
		t.Fatalf("offered %v, retry at %v before any target subscribed", offered, w.retryAt)
	}
	subscribed = true
	w.run(context.Background())
	if len(box.delivered) != 2 || box.delivered[1] != 2 || len(offered) != 3 || w.retryAt.IsZero() {
		t.Fatalf("delivered %v, offered %v, retry at %v", box.delivered, offered, w.retryAt)
	}
	w.run(context.Background())
	if len(offered) != 3 {
		t.Error("retried before witnessRetry passed")
	}

	w.retryAt = time.Time{}
	box.pending, box.markErr = []pgdb.ChainCheckpoint{{ID: 1}}, errors.New("down")
	w.run(context.Background())
	box.listErr = errors.New("down")
	w.run(context.Background())
	stopped, cancel := context.WithCancel(context.Background())
	cancel()
	w.run(stopped)
	if n := logs.Len(); n != 2 {
		t.Errorf("logged %d warnings, want 2 (a failed mark and a failed list, not the stopped pass)", n)
	}
}
