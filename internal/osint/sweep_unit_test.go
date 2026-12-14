package osint

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"go.uber.org/zap"

	"tester-harness/internal/events"
	"tester-harness/internal/mcp"
	"tester-harness/internal/toolapi"
)

type recordingBus struct {
	mu  sync.Mutex
	evs []events.ActivityEvent
}

func (b *recordingBus) Publish(ev events.ActivityEvent) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.evs = append(b.evs, ev)
}
func (b *recordingBus) Subscribe(events.Filter) (<-chan events.ActivityEvent, func()) {
	return nil, func() {}
}
func (b *recordingBus) Recent(events.Filter) []events.ActivityEvent { return nil }

func textResult(s string) *toolapi.ToolResult {
	return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: s}}}
}

func TestSweepWithOptionsPreconditions(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	if _, err := NewSweeper(nil, nil, nil, nil, nil, nil, nil).SweepWithOptions(ctx, 1, ModePassiveOnly, SweepOptions{}); err == nil ||
		!strings.Contains(err.Error(), "mcp server not configured") {
		t.Errorf("nil server err = %v", err)
	}

	srv := mcp.NewServer(zap.NewNop())
	sw := NewSweeper(srv, nil, nil, nil, nil, nil, nil)
	if _, err := sw.SweepWithOptions(ctx, 1, "bogus", SweepOptions{}); err == nil ||
		!strings.Contains(err.Error(), `unknown mode "bogus"`) || !strings.Contains(err.Error(), ModePassiveOnly) {
		t.Errorf("unknown mode err = %v", err)
	}
	res, err := sw.SweepWithOptions(ctx, 7, ModePassiveOnly, SweepOptions{})
	if err == nil || !strings.Contains(err.Error(), "engagements store not configured") {
		t.Errorf("nil engagements err = %v", err)
	}
	if res.EngagementID != 7 || res.Mode != ModePassiveOnly || res.StartedAt.IsZero() {
		t.Errorf("partial result = %+v", res)
	}
}

func TestRunStepOutcomes(t *testing.T) {
	t.Parallel()
	srv := mcp.NewServer(zap.NewNop())
	srv.RegisterTool(toolapi.Tool{Name: "subfinder"}, func(context.Context, map[string]any) (*toolapi.ToolResult, error) {
		return textResult("www.example.com\nother.test\nwww.example.com\n"), nil
	})
	srv.RegisterTool(toolapi.Tool{Name: "crt_sh"}, func(context.Context, map[string]any) (*toolapi.ToolResult, error) {
		r := textResult("crt.sh: upstream 502\nsecond line")
		r.IsError = true
		return r, nil
	})
	srv.RegisterTool(toolapi.Tool{Name: "gau"}, func(context.Context, map[string]any) (*toolapi.ToolResult, error) {
		return textResult(strings.Repeat("x", 1000)), errors.New("boom")
	})
	sw := NewSweeper(srv, nil, nil, nil, nil, nil, nil)
	ctx := context.Background()

	res := &SweepResult{}
	sn := sw.runStep(ctx, 1, "subfinder", "example.com", res)
	if sn.Error != "" || sn.Found != 0 {
		t.Errorf("subfinder step = %+v", sn)
	}
	if got := res.subs["www.example.com"]; !got["subfinder"] || len(res.subs) != 1 {
		t.Errorf("noted subdomains = %v; want only in-domain www.example.com", res.subs)
	}

	sn = sw.runStep(ctx, 1, "crt_sh", "example.com", res)
	if sn.Error != "crt.sh: upstream 502" || sn.Found != 0 {
		t.Errorf("tool-error step = %+v", sn)
	}

	sn = sw.runStep(ctx, 1, "gau", "example.com", res)
	if sn.Error == "" || sn.Found != 0 {
		t.Errorf("call-error step = %+v", sn)
	}

	sn = sw.runStep(ctx, 1, "no_such_tool", "example.com", res)
	if sn.Error == "" {
		t.Error("unregistered tool must report an error")
	}
}

func TestIngestWithoutStores(t *testing.T) {
	t.Parallel()
	sw := NewSweeper(nil, nil, nil, nil, nil, nil, nil)
	ctx := context.Background()
	res := &SweepResult{}

	if n := sw.ingest(ctx, 1, "unknown_tool", "example.com", "data", res); n != 0 {
		t.Errorf("unknown tool ingest = %d", n)
	}
	if n := sw.ingest(ctx, 1, "gau", "example.com", "https://a.example.com/x\n", res); n != 0 || res.URLs != 0 {
		t.Errorf("urls without store: n=%d res=%+v", n, res)
	}
	if n := sw.ingest(ctx, 1, "whois", "example.com", "Registrar: X\n", res); n != 0 {
		t.Errorf("whois without notes = %d", n)
	}
	raw := "example.com. 300 IN A 198.51.100.5\nexample.com. 300 IN NS ns1.example.com.\n"
	if n := sw.ingest(ctx, 1, "dns_lookup", "example.com", raw, res); n != 0 || res.Hosts != 0 {
		t.Errorf("dns without stores: n=%d hosts=%d", n, res.Hosts)
	}
	sw.recordOutOfScope(ctx, 1, "203.0.113.9", res)
	if res.OutOfScopeIPs != 1 {
		t.Errorf("out-of-scope count = %d", res.OutOfScopeIPs)
	}
	if n := sw.recordHost(ctx, 1, "198.51.100.5", "example.com", res); n != 0 {
		t.Errorf("recordHost without store = %d", n)
	}
}

func TestPublishSweepStatus(t *testing.T) {
	t.Parallel()
	NewSweeper(nil, nil, nil, nil, nil, nil, nil).publishSweep(SweepResult{}) // nil bus is a no-op

	bus := &recordingBus{}
	sw := NewSweeper(nil, nil, nil, nil, nil, bus, nil)
	sw.publishSweep(SweepResult{EngagementID: 3, Mode: ModePassiveOnly, StepsRun: 4, StepErrors: 4, Domains: []string{"example.com"}})
	sw.publishSweep(SweepResult{EngagementID: 3, Mode: ModePassiveOnly, StepsRun: 4, StepErrors: 1, Subdomains: 2})
	sw.publishSweep(SweepResult{})
	sw.publishHost(3, "198.51.100.5", "example.com", "dns_lookup")

	if len(bus.evs) != 4 {
		t.Fatalf("events = %d", len(bus.evs))
	}
	if bus.evs[0].Status != events.StatusFailed || bus.evs[1].Status != events.StatusCompleted || bus.evs[2].Status != events.StatusCompleted {
		t.Errorf("statuses = %v %v %v", bus.evs[0].Status, bus.evs[1].Status, bus.evs[2].Status)
	}
	if bus.evs[0].Type != events.TypeOSINTSweep || bus.evs[0].EngagementID != 3 || bus.evs[0].Payload["domains"] != 1 {
		t.Errorf("sweep event = %+v", bus.evs[0])
	}
	if bus.evs[1].Payload["subdomains_found"] != 2 {
		t.Errorf("payload = %v", bus.evs[1].Payload)
	}
	h := bus.evs[3]
	if h.Type != events.TypeDiscoveryHost || h.Payload["address"] != "198.51.100.5" || h.Payload["via"] != "osint:dns_lookup" {
		t.Errorf("host event = %+v", h)
	}
	NewSweeper(nil, nil, nil, nil, nil, nil, nil).publishHost(1, "198.51.100.5", "h", "t") // nil bus no-op
}

func TestTextHelpers(t *testing.T) {
	t.Parallel()
	if resultText(nil) != "" {
		t.Error("nil result text must be empty")
	}
	r := &toolapi.ToolResult{Content: []toolapi.Content{{Text: "a"}, {Text: "b"}}}
	if resultText(r) != "ab" {
		t.Errorf("resultText = %q", resultText(r))
	}
	if excerpt("  short  ", 10) != "short" || excerpt("abcdef", 3) != "abc…" {
		t.Error("excerpt trimming/truncation")
	}
	if firstLine("  one\ntwo") != "one" || firstLine("solo") != "solo" {
		t.Error("firstLine")
	}
}

func TestWriteSummaryWithoutNotes(t *testing.T) {
	t.Parallel()
	NewSweeper(nil, nil, nil, nil, nil, nil, nil).writeSummary(context.Background(), SweepResult{})
}
