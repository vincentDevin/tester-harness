package events

import (
	"sync"
	"testing"
	"time"
)

func recv(t *testing.T, ch <-chan ActivityEvent) (ActivityEvent, bool) {
	t.Helper()
	select {
	case ev, ok := <-ch:
		return ev, ok
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for event")
		return ActivityEvent{}, false
	}
}

func TestPublishStampsIDAndTime(t *testing.T) {
	b := NewMemBusWithDrain(nil, 10, DrainConfig{}, nil)
	ch, cancel := b.Subscribe(Filter{})
	defer cancel()

	b.Publish(ActivityEvent{Type: TypeToolCall, Source: SourceAgent})
	ev, _ := recv(t, ch)
	if ev.ID == "" {
		t.Fatal("expected Publish to stamp a non-empty ID")
	}
	if ev.CreatedAt.IsZero() {
		t.Fatal("expected Publish to stamp CreatedAt")
	}
}

func TestStableIDNotOverwritten(t *testing.T) {
	b := NewMemBusWithDrain(nil, 10, DrainConfig{}, nil)
	ch, cancel := b.Subscribe(Filter{})
	defer cancel()

	b.Publish(ActivityEvent{ID: "exec-123", Type: TypeToolCall, Source: SourceMCPExternal})
	ev, _ := recv(t, ch)
	if ev.ID != "exec-123" {
		t.Fatalf("ID = %q, want exec-123 (caller-supplied IDs must survive)", ev.ID)
	}
}

func TestFilterMatching(t *testing.T) {
	b := NewMemBusWithDrain(nil, 10, DrainConfig{}, nil)
	ch, cancel := b.Subscribe(Filter{TargetID: "t1", Source: SourceMCPExternal})
	defer cancel()

	// Non-matching: wrong target.
	b.Publish(ActivityEvent{Type: TypeToolCall, Source: SourceMCPExternal, TargetID: "t2"})
	// Non-matching: wrong source.
	b.Publish(ActivityEvent{Type: TypeToolCall, Source: SourceAgent, TargetID: "t1"})
	// Matching.
	b.Publish(ActivityEvent{ID: "want", Type: TypeToolCall, Source: SourceMCPExternal, TargetID: "t1"})

	ev, _ := recv(t, ch)
	if ev.ID != "want" {
		t.Fatalf("got %q, want the only matching event", ev.ID)
	}
}

func TestRecentReplayWithFilter(t *testing.T) {
	b := NewMemBusWithDrain(nil, 100, DrainConfig{}, nil)
	b.Publish(ActivityEvent{Type: TypeToolCall, Source: SourceAgent, TargetID: "a"})
	b.Publish(ActivityEvent{Type: TypeToolCall, Source: SourceAgent, TargetID: "b"})
	b.Publish(ActivityEvent{Type: TypeVulnerabilityRecorded, Source: SourceMCPExternal, TargetID: "a"})

	got := b.Recent(Filter{TargetID: "a"})
	if len(got) != 2 {
		t.Fatalf("Recent(target=a) returned %d events, want 2", len(got))
	}
	if len(b.Recent(Filter{Type: TypeVulnerabilityRecorded})) != 1 {
		t.Fatal("Recent(type=vuln) should return exactly 1")
	}
}

func TestRingBufferTrims(t *testing.T) {
	b := NewMemBusWithDrain(nil, 3, DrainConfig{}, nil)
	for i := 0; i < 10; i++ {
		b.Publish(ActivityEvent{Type: TypeToolCall, Source: SourceAgent})
	}
	if got := len(b.Recent(Filter{})); got != 3 {
		t.Fatalf("ring kept %d events, want cap of 3", got)
	}
}

func TestSlowSubscriberDoesNotBlockPublisher(t *testing.T) {
	b := NewMemBusWithDrain(nil, 1000, DrainConfig{}, nil)
	// Subscribe but never read: the 64-deep buffer fills and further sends are
	// dropped rather than blocking Publish.
	_, cancel := b.Subscribe(Filter{})
	defer cancel()

	done := make(chan struct{})
	go func() {
		for i := 0; i < 500; i++ {
			b.Publish(ActivityEvent{Type: TypeToolCall, Source: SourceAgent})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Publish blocked on a slow subscriber (drop-on-full broken)")
	}
}

func TestCancelUnsubscribes(t *testing.T) {
	b := NewMemBusWithDrain(nil, 10, DrainConfig{}, nil)
	ch, cancel := b.Subscribe(Filter{})
	cancel()
	// Channel is closed by cancel; a publish must not panic and the channel
	// must read closed.
	b.Publish(ActivityEvent{Type: TypeToolCall, Source: SourceAgent})
	if _, ok := <-ch; ok {
		t.Fatal("expected channel to be closed after cancel")
	}
}

// TestPublishCancelRace hammers Publish concurrently with subscriber cancels —
// the ordinary SSE pattern where clients disconnect (closing their channel) on
// every tab close while tool execution keeps publishing. Before the fix, Publish
// sent to a snapshot of subscriber channels taken under one lock acquisition and
// released before the send, so a cancel could close a channel between snapshot
// and send → "panic: send on closed channel" (and a -race report). The fix fans
// out under the lock and closes under the same lock, making that impossible.
// Reliably red on the unfixed tree; runs well under -race.
func TestPublishCancelRace(_ *testing.T) {
	const (
		iterations  = 50
		subscribers = 10
		publishes   = 100
	)
	for iter := 0; iter < iterations; iter++ {
		b := NewMemBusWithDrain(nil, 100, DrainConfig{}, nil)

		// Subscribers that drain so their 64-deep buffers never fill (keeping the
		// non-blocking sends in the "case ch <- ev" arm, the one that touches the
		// channel and would panic on a closed one).
		cancels := make([]func(), subscribers)
		drainWG := &sync.WaitGroup{}
		for i := 0; i < subscribers; i++ {
			ch, cancel := b.Subscribe(Filter{})
			cancels[i] = cancel
			drainWG.Add(1)
			go func(c <-chan ActivityEvent) {
				defer drainWG.Done()
				for {
					if _, ok := <-c; !ok {
						break
					}
				}
			}(ch)
		}

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			for i := 0; i < publishes; i++ {
				b.Publish(ActivityEvent{Type: TypeToolCall, Source: SourceAgent})
			}
		}()
		go func() {
			defer wg.Done()
			for _, cancel := range cancels {
				cancel()
			}
		}()
		wg.Wait()

		// cancel() closes each channel, which terminates the drain goroutines.
		drainWG.Wait()
	}
	// Reaching here without the runtime aborting is the pass.
}
