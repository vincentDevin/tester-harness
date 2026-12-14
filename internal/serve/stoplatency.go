package serve

import (
	"fmt"
	"sync"
	"time"

	"tester-harness/internal/events"
	"tester-harness/internal/toolapi"
)

// stopTracker measures how long an engagement keeps running after the
// operator stops it (a hold with stop_running, or an abort): from the stop to
// the moment its last in-flight tool call finishes, published as
// engagement_stopped. Calls are matched by execution id, because a call's
// terminal event may carry no engagement once an abort has unbound it.
type stopTracker struct {
	mu       sync.Mutex
	running  map[string]int64 // execution id → engagement it started under
	inflight map[int64]int
	pending  map[int64]stopRequest
	bus      events.Bus
	now      func() time.Time
}

type stopRequest struct {
	at    time.Time
	calls int
}

func newStopTracker(bus events.Bus) *stopTracker {
	return &stopTracker{
		running: map[string]int64{}, inflight: map[int64]int{}, pending: map[int64]stopRequest{},
		bus: bus, now: time.Now,
	}
}

// observe follows every tool call's running and terminal state.
func (t *stopTracker) observe(info toolapi.ExecInfo) {
	if info.Exec == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	id := info.Exec.ID
	if info.Exec.EndTime == nil {
		if info.EngagementID != 0 {
			t.running[id] = info.EngagementID
			t.inflight[info.EngagementID]++
		}
		return
	}
	eng, ok := t.running[id]
	if !ok {
		return
	}
	delete(t.running, id)
	t.inflight[eng]--
	if t.inflight[eng] <= 0 {
		delete(t.inflight, eng)
		if req, stopping := t.pending[eng]; stopping {
			delete(t.pending, eng)
			t.publish(eng, req)
		}
	}
}

// requested marks a stop of the engagement. With nothing running it has
// stopped already.
func (t *stopTracker) requested(engagementID int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	req := stopRequest{at: t.now(), calls: t.inflight[engagementID]}
	if req.calls == 0 {
		t.publish(engagementID, req)
		return
	}
	t.pending[engagementID] = req
}

func (t *stopTracker) publish(engagementID int64, req stopRequest) {
	if t.bus == nil {
		return
	}
	latency := t.now().Sub(req.at)
	t.bus.Publish(events.ActivityEvent{
		Type: events.TypeEngagementStopped, Source: events.SourceSystem, Status: events.StatusCompleted,
		EngagementID: engagementID,
		Title:        fmt.Sprintf("Engagement %d stopped %s after the operator's stop", engagementID, latency.Round(time.Millisecond)),
		Payload: map[string]any{
			"latency_ms": latency.Milliseconds(), "calls_stopped": req.calls, "stop_requested_at": req.at,
		},
	})
}
