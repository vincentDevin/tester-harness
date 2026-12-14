package events

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// fakeSink implements both Sink and BatchSink for drain tests. When block is
// non-nil, Persist/PersistBatch wait on it (to wedge the drain and force the
// sink queue to overflow). batchErr forces the BatchSink path to fail (so the
// drain falls back per-event); failOn marks event IDs whose per-event Persist
// should fail.
type fakeSink struct {
	mu        sync.Mutex
	persisted []ActivityEvent
	batchErr  error
	failOn    map[string]bool
	block     chan struct{}
}

// Persist and PersistBatch read failOn and batchErr under mu, as a test that
// changes them while the drain runs writes them.
func (s *fakeSink) Persist(_ context.Context, ev ActivityEvent) error {
	if s.block != nil {
		<-s.block
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failOn[ev.ID] {
		return errors.New("boom")
	}
	s.persisted = append(s.persisted, ev)
	return nil
}

func (s *fakeSink) PersistBatch(_ context.Context, evs []ActivityEvent) error {
	if s.block != nil {
		<-s.block
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.batchErr != nil {
		return s.batchErr
	}
	s.persisted = append(s.persisted, evs...)
	return nil
}

func (s *fakeSink) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.persisted)
}

func waitFor(t *testing.T, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal(msg)
}

func TestDrainFlushesByInterval(t *testing.T) {
	s := &fakeSink{}
	b := NewMemBusWithDrain(s, 10, DrainConfig{BatchSize: 1000, FlushInterval: 15 * time.Millisecond}, nil)
	defer b.Close(time.Second)

	for i := 0; i < 3; i++ {
		b.Publish(ActivityEvent{Type: TypeToolCall, Source: SourceAgent})
	}
	waitFor(t, func() bool { return s.count() == 3 }, "interval flush did not persist all 3 events")
}

func TestDrainFlushesBySize(t *testing.T) {
	s := &fakeSink{}
	// Long interval so only the size trigger can flush.
	b := NewMemBusWithDrain(s, 10, DrainConfig{BatchSize: 3, FlushInterval: time.Hour}, nil)
	defer b.Close(time.Second)

	for i := 0; i < 3; i++ {
		b.Publish(ActivityEvent{Type: TypeToolCall, Source: SourceAgent})
	}
	waitFor(t, func() bool { return s.count() == 3 }, "size-triggered flush did not persist the batch")
}

func TestCloseFlushesPendingTail(t *testing.T) {
	s := &fakeSink{}
	// Neither size nor interval will fire before Close — only the flush-on-stop path.
	b := NewMemBusWithDrain(s, 10, DrainConfig{BatchSize: 1000, FlushInterval: time.Hour}, nil)
	for i := 0; i < 5; i++ {
		b.Publish(ActivityEvent{Type: TypeToolCall, Source: SourceAgent})
	}
	b.Close(2 * time.Second)
	if s.count() != 5 {
		t.Fatalf("Close flushed %d events, want the full pending tail of 5", s.count())
	}
	if st := b.Stats(); st.SinkHandled != 5 {
		t.Fatalf("Stats.SinkHandled = %d, want 5", st.SinkHandled)
	}
}

func TestSinkQueueFullCountsDroppedSink(t *testing.T) {
	block := make(chan struct{})
	s := &fakeSink{block: block}
	// Tiny queue + batch-of-1 + blocking sink: the drain pulls one event and
	// wedges in flush, the 2-deep queue fills, and the rest are shed + counted.
	b := NewMemBusWithDrain(s, 10, DrainConfig{QueueSize: 2, BatchSize: 1, FlushInterval: time.Hour}, nil)

	for i := 0; i < 50; i++ {
		b.Publish(ActivityEvent{Type: TypeToolCall, Source: SourceAgent})
	}
	if st := b.Stats(); st.EnqueueDropped == 0 {
		t.Fatalf("expected dropped_sink > 0 with a wedged sink and tiny queue, got %d", st.EnqueueDropped)
	}
	close(block) // let the wedged sink proceed so Close can finish
	b.Close(2 * time.Second)
}

func TestBatchFallbackOnError(t *testing.T) {
	s := &fakeSink{
		batchErr: errors.New("batch boom"), // force per-event fallback every flush
		failOn:   map[string]bool{"poison": true},
	}
	b := NewMemBusWithDrain(s, 10, DrainConfig{BatchSize: 1000, FlushInterval: time.Hour}, nil)

	b.Publish(ActivityEvent{ID: "a", Type: TypeToolCall, Source: SourceAgent})
	b.Publish(ActivityEvent{ID: "poison", Type: TypeToolCall, Source: SourceAgent})
	b.Publish(ActivityEvent{ID: "b", Type: TypeToolCall, Source: SourceAgent})
	b.Close(2 * time.Second)

	if s.count() != 2 {
		t.Fatalf("per-event fallback persisted %d events, want 2 (poison row dropped)", s.count())
	}
	st := b.Stats()
	if st.PersistFailed != 1 {
		t.Fatalf("Stats.PersistFailed = %d, want 1", st.PersistFailed)
	}
	if st.SinkHandled != 2 {
		t.Fatalf("Stats.SinkHandled = %d, want 2", st.SinkHandled)
	}
}

func TestFanoutDropCounter(t *testing.T) {
	// Live-only bus (nil sink): exercise only the fan-out path + counter.
	b := NewMemBusWithDrain(nil, 1000, DrainConfig{}, nil)
	_, cancel := b.Subscribe(Filter{}) // never read → its 64-deep buffer fills
	defer cancel()

	for i := 0; i < 500; i++ {
		b.Publish(ActivityEvent{Type: TypeToolCall, Source: SourceAgent})
	}
	if st := b.Stats(); st.FanoutDropped == 0 {
		t.Fatal("expected dropped_fanout > 0 for an unread subscriber")
	}
}

func TestLiveOnlyBusCloseIsNoop(t *testing.T) {
	b := NewMemBusWithDrain(nil, 10, DrainConfig{}, nil)
	b.Close(time.Second) // must not panic / hang on a nil sink
	if st := b.Stats(); st.QueueCap != 0 {
		t.Fatalf("live-only bus QueueCap = %d, want 0 (no drain channel)", st.QueueCap)
	}
}

// plainSink implements Sink but deliberately NOT BatchSink, so the drain must
// take the per-event persistEach path.
type plainSink func(ctx context.Context, ev ActivityEvent) error

func (f plainSink) Persist(ctx context.Context, ev ActivityEvent) error { return f(ctx, ev) }

func TestPlainSinkFuncUsesPerEventPath(t *testing.T) {
	var n int
	var mu sync.Mutex
	// plainSink does NOT implement BatchSink → drain must use persistEach.
	sink := plainSink(func(_ context.Context, _ ActivityEvent) error {
		mu.Lock()
		n++
		mu.Unlock()
		return nil
	})
	b := NewMemBusWithDrain(sink, 10, DrainConfig{BatchSize: 1000, FlushInterval: time.Hour}, nil)
	for i := 0; i < 4; i++ {
		b.Publish(ActivityEvent{Type: TypeToolCall, Source: SourceAgent})
	}
	b.Close(2 * time.Second)
	mu.Lock()
	defer mu.Unlock()
	if n != 4 {
		t.Fatalf("per-event path persisted %d, want 4", n)
	}
}
