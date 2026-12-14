package serve

import (
	"testing"
	"time"

	"tester-harness/internal/events"
	"tester-harness/internal/toolapi"
)

func execState(id string, eng int64, done bool) toolapi.ExecInfo {
	ex := &toolapi.ToolExecution{ID: id, ToolName: "nmap"}
	if done {
		end := time.Now()
		ex.EndTime = &end
	}
	return toolapi.ExecInfo{EngagementID: eng, Exec: ex}
}

func TestStopLatency(t *testing.T) {
	bus := &recBus{}
	tr := newStopTracker(bus)
	clock := time.Date(2026, 3, 15, 12, 0, 0, 0, time.UTC)
	tr.now = func() time.Time { return clock }

	// Nothing running: the stop is immediate.
	tr.requested(9)
	if len(bus.evs) != 1 || bus.evs[0].Type != events.TypeEngagementStopped || bus.evs[0].Payload["latency_ms"] != int64(0) || bus.evs[0].Payload["calls_stopped"] != 0 {
		t.Fatalf("idle stop = %+v", bus.evs)
	}

	// Two calls running when the operator stops engagement 7; one on 8.
	tr.observe(execState("a", 7, false))
	tr.observe(execState("b", 7, false))
	tr.observe(execState("c", 8, false))
	tr.observe(execState("x", 0, false)) // unbound: never tracked
	tr.requested(7)
	clock = clock.Add(1500 * time.Millisecond)
	tr.observe(execState("a", 7, true))
	if len(bus.evs) != 1 {
		t.Fatal("stopped while a call was still running")
	}
	clock = clock.Add(500 * time.Millisecond)
	// The abort unbound the session: the last call's terminal event has no engagement.
	tr.observe(execState("b", 0, true))
	if len(bus.evs) != 2 {
		t.Fatalf("events = %d, want the stop once the last call finished", len(bus.evs))
	}
	ev := bus.evs[1]
	if ev.EngagementID != 7 || ev.Source != events.SourceSystem || ev.Payload["latency_ms"] != int64(2000) || ev.Payload["calls_stopped"] != 2 {
		t.Errorf("stop event = %+v", ev)
	}

	// Engagement 8 was never stopped: its call finishing publishes nothing.
	tr.observe(execState("c", 8, true))
	tr.observe(execState("unknown", 8, true))
	tr.observe(toolapi.ExecInfo{})
	if len(bus.evs) != 2 {
		t.Errorf("unexpected events: %+v", bus.evs[2:])
	}
	newStopTracker(nil).requested(1)
}
