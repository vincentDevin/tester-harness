package serve

import (
	"context"
	"testing"
	"time"

	"tester-harness/internal/events"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"
)

func TestToolCallEventNamesTheRoE(t *testing.T) {
	running := toolapi.ExecInfo{
		Source: events.SourceAgent, EngagementID: 7, RoEID: 3, SignoffID: 9,
		Exec: &toolapi.ToolExecution{ID: "x1", ToolName: "nmap", Status: "running"},
	}
	ev := toolCallEvent(running, nil)
	if ev.Type != events.TypeToolCall || ev.ID != "x1" || ev.EngagementID != 7 ||
		ev.Payload[events.PayloadRoEID] != int64(3) || ev.Payload[events.PayloadSignoffID] != int64(9) {
		t.Errorf("running event = %+v", ev)
	}

	end := time.Now()
	done := toolapi.ExecInfo{
		EngagementID: 7, RoEID: 3,
		Exec: &toolapi.ToolExecution{
			ID: "x1", ToolName: "nmap", Status: "completed", EndTime: &end, Duration: 2 * time.Second,
			Result: &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: "80/tcp open"}}},
		},
	}
	ev = toolCallEvent(done, nil)
	if ev.DurationMS != 2000 || ev.Payload["output"] == nil || ev.Payload[events.PayloadRoEID] != int64(3) {
		t.Errorf("terminal event = %+v", ev)
	}
	if _, signed := ev.Payload[events.PayloadSignoffID]; signed {
		t.Error("an attested RoE was given a signoff_id")
	}

	unbound := toolapi.ExecInfo{Exec: &toolapi.ToolExecution{ID: "x2", ToolName: "whois", Status: "running"}}
	if ev := toolCallEvent(unbound, nil); ev.Payload != nil {
		t.Errorf("an unbound call carries payload %v", ev.Payload)
	}
}

func TestRefusalsNameTheRoE(t *testing.T) {
	bus := &recBus{}
	ctx, err := sandbox.BindEngagement(context.Background(), 12, "tid", "app.example.com", nil, sandbox.EngagementState{RoE: sandbox.RoERef{RoEID: 5, SignoffID: 6}})
	if err != nil {
		t.Fatal(err)
	}
	scopeViolationObserver(bus)(ctx, "nmap", sandbox.RuleOutOfScope, nil, "out of scope")
	toolACLObserver(bus)(ctx, "nmap", "not granted")
	for _, ev := range bus.evs {
		if ev.Payload[events.PayloadRoEID] != int64(5) || ev.Payload[events.PayloadSignoffID] != int64(6) {
			t.Errorf("%s payload = %v", ev.Type, ev.Payload)
		}
	}
	if len(bus.evs) != 2 {
		t.Fatalf("events = %d, want 2", len(bus.evs))
	}
}
