package serve

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"tester-harness/internal/events"
)

type stubMatches struct {
	mu      sync.Mutex
	ran     []int64
	open    []int64
	openErr error
	err     error
	n       int
}

func (s *stubMatches) Correlate(_ context.Context, id int64) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ran = append(s.ran, id)
	return s.n, s.err
}

func (s *stubMatches) OpenEngagements(context.Context) ([]int64, error) { return s.open, s.openErr }

func (s *stubMatches) seen() []int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.ran)
}

// A sweep correlates its engagement; an import, every open one.
func TestCVECorrelationTriggers(t *testing.T) {
	stub := &stubMatches{open: []int64{4, 5}, n: 2}
	bus := events.NewMemBusWithDrain(nil, 32, events.DrainConfig{}, zap.NewNop())
	core, logs := observer.New(zap.InfoLevel)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { cveCorrelation{matches: stub, bus: bus, log: zap.New(core)}.run(ctx); close(done) }()

	// run subscribes in its own goroutine: publish until it is heard.
	deadline := time.Now().Add(5 * time.Second)
	for !slices.Contains(stub.seen(), 9) && time.Now().Before(deadline) {
		bus.Publish(events.ActivityEvent{Type: events.TypeDiscoverySweep, EngagementID: 9})
		time.Sleep(10 * time.Millisecond)
	}
	bus.Publish(events.ActivityEvent{Type: events.TypeDiscoverySweep})
	bus.Publish(events.ActivityEvent{Type: events.TypeCVEImported})
	for !(slices.Contains(stub.seen(), 4) && slices.Contains(stub.seen(), 5)) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	got := stub.seen()
	if !slices.Contains(got, 9) || !slices.Contains(got, 4) || !slices.Contains(got, 5) || slices.Contains(got, 0) {
		t.Errorf("correlated %v, want the swept engagement and every open one, and never engagement 0", got)
	}
	if logs.FilterMessage("Matched CVE data to an engagement's services").Len() == 0 {
		t.Error("matches were not reported")
	}
}

func TestCVECorrelationFailures(t *testing.T) {
	core, logs := observer.New(zap.InfoLevel)
	c := cveCorrelation{matches: &stubMatches{err: errors.New("down")}, log: zap.New(core)}
	c.correlate(context.Background(), 3)
	if logs.FilterMessage("Matching CVE data to an engagement's services failed").Len() != 1 {
		t.Error("a failed correlation was not reported")
	}
	quiet := cveCorrelation{matches: &stubMatches{}, log: zap.New(core)}
	quiet.correlate(context.Background(), 3)
	if logs.FilterMessage("Matched CVE data to an engagement's services").Len() != 0 {
		t.Error("an engagement with no matches was reported as matched")
	}

	stub := &stubMatches{openErr: errors.New("down")}
	bus := events.NewMemBusWithDrain(nil, 32, events.DrainConfig{}, zap.NewNop())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { cveCorrelation{matches: stub, bus: bus, log: zap.New(core)}.run(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for logs.FilterMessage("Could not list the engagements to match imported CVE data against").Len() == 0 && time.Now().Before(deadline) {
		bus.Publish(events.ActivityEvent{Type: events.TypeCVEImported})
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	if logs.FilterMessage("Could not list the engagements to match imported CVE data against").Len() == 0 {
		t.Error("a failure to list open engagements was not reported")
	}
}
