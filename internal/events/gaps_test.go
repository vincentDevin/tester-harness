package events

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"
)

// A flooded bus drops telemetry, records how much as one audit_gap row, and
// loses no accountability event.
func TestFloodedBusLosesNoAccountabilityEvent(t *testing.T) {
	sink := &fakeSink{block: make(chan struct{})}
	b := NewMemBusWithDrain(sink, 8, DrainConfig{QueueSize: 4, BatchSize: 2, FlushInterval: time.Millisecond, WriteTimeout: 5 * time.Second}, zap.NewNop())

	b.Publish(ActivityEvent{Type: TypeToolCall}) // the drain takes this one and wedges on it
	time.Sleep(20 * time.Millisecond)
	for i := range 30 {
		b.Publish(ActivityEvent{ID: fmt.Sprintf("t%d", i), Type: TypeToolCall})
	}
	var wg sync.WaitGroup
	for i := range 3 {
		wg.Go(func() { b.Publish(ActivityEvent{ID: fmt.Sprintf("a%d", i), Type: TypeRoESigned}) })
	}
	time.Sleep(50 * time.Millisecond)
	close(sink.block)
	wg.Wait()
	b.Close(2 * time.Second)

	dropped := b.Stats().EnqueueDropped
	if dropped == 0 {
		t.Fatal("the flood dropped nothing; the test did not overflow the queue")
	}
	var accountable int
	var gapped int64
	for _, ev := range sink.persisted {
		switch ev.Type {
		case TypeRoESigned:
			accountable++
		case TypeAuditGap:
			if ev.Payload["reason"] != GapQueueFull {
				t.Errorf("gap reason = %v", ev.Payload["reason"])
			}
			gapped += ev.Payload["dropped"].(int64)
		}
	}
	if accountable != 3 || gapped != dropped {
		t.Errorf("recorded %d of 3 accountability events, and gaps for %d of %d dropped", accountable, gapped, dropped)
	}
}

// A failed write is a gap too; a gap that cannot be written is kept and
// written with the next flush.
func TestFailedWritesAreGaps(t *testing.T) {
	sink := &fakeSink{batchErr: errors.New("down"), failOn: map[string]bool{"x1": true, "x2": true}}
	b := NewMemBusWithDrain(sink, 8, DrainConfig{BatchSize: 8, FlushInterval: 5 * time.Millisecond}, zap.NewNop())
	b.Publish(ActivityEvent{ID: "x1", Type: TypeToolCall})
	b.Publish(ActivityEvent{ID: "x2", Type: TypeRoESigned})
	waitFor(t, func() bool { return b.Stats().PersistFailed >= 2 }, "both writes to fail")

	var g gaps
	g.note(GapInsertFailed, 2, time.Unix(10, 0), time.Unix(20, 0))
	evs := g.take()
	g.restore(evs[0])
	again := g.take()
	if len(again) != 1 || again[0].Payload["dropped"] != int64(2) || again[0].Payload["first_at"] != evs[0].Payload["first_at"] {
		t.Fatalf("restored gap = %+v", again)
	}
	if g.take() != nil {
		t.Error("a taken gap came back")
	}

	sink.mu.Lock()
	sink.batchErr, sink.failOn = nil, nil
	sink.mu.Unlock()
	b.Publish(ActivityEvent{ID: "x3", Type: TypeToolCall})
	waitFor(t, func() bool {
		sink.mu.Lock()
		defer sink.mu.Unlock()
		for _, ev := range sink.persisted {
			if ev.Type == TypeAuditGap && ev.Payload["dropped"] == int64(2) && ev.Payload["reason"] == GapInsertFailed {
				return true
			}
		}
		return false
	}, "the failed writes to be recorded as a gap")
	b.Close(time.Second)
}

// Telemetry publishing keeps its cost: classification adds nothing to the
// path of an event the queue accepts.
func BenchmarkPublishTelemetry(b *testing.B) {
	bus := NewMemBusWithDrain(&fakeSink{}, 200, DrainConfig{QueueSize: 1 << 16}, zap.NewNop())
	defer bus.Close(time.Second)
	ev := ActivityEvent{Type: TypeToolCall, Source: SourceAgent, ToolName: "nmap"}
	b.ReportAllocs()
	for b.Loop() {
		bus.Publish(ev)
	}
}

// PublishDurable writes before it publishes; a failed write publishes
// nothing, is counted, and is the caller's to handle.
func TestPublishDurable(t *testing.T) {
	sink := &fakeSink{failOn: map[string]bool{"bad": true}}
	b := NewMemBusWithDrain(sink, 8, DrainConfig{FlushInterval: time.Millisecond}, zap.NewNop())
	ch, cancel := b.Subscribe(Filter{})
	defer cancel()

	if err := b.PublishDurable(context.Background(), ActivityEvent{Type: TypeRoESigned}); err != nil {
		t.Fatal(err)
	}
	got := <-ch
	if !got.Persisted || got.ID == "" || sink.count() != 1 {
		t.Fatalf("published %+v, %d written", got, sink.count())
	}
	if err := b.PublishDurable(context.Background(), ActivityEvent{ID: "bad", Type: TypeToolCall}); err == nil {
		t.Fatal("a failed write was not reported")
	}
	select {
	case ev := <-ch:
		t.Fatalf("a failed write was published: %+v", ev)
	case <-time.After(20 * time.Millisecond):
	}
	b.Close(time.Second)
	if s := b.Stats(); s.DurableFailed != 1 || sink.count() != 1 {
		t.Errorf("stats %+v, %d written: the persisted event was written twice, or the failure not counted", s, sink.count())
	}

	bare := NewMemBusWithDrain(nil, 8, DrainConfig{}, zap.NewNop())
	if err := bare.PublishDurable(context.Background(), ActivityEvent{Type: TypeRoESigned}); err != nil || len(bare.Recent(Filter{})) != 1 {
		t.Error("a bus without a sink did not publish")
	}
}
