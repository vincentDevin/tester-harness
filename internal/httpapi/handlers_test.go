package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.uber.org/zap"

	"tester-harness/internal/events"
	"tester-harness/internal/mcp"
)

func TestBadIDsAreRejected(t *testing.T) {
	h := New(Deps{}).Handler()
	for _, path := range []string{
		"/api/engagements/x",
		"/api/engagements/x/findings",
		"/api/engagements/x/detection",
		"/api/engagements/x/coverage",
		"/api/engagements/x/report",
		"/api/engagements/x/hosts",
		"/api/engagements/x/osint-assets",
		"/api/engagements/x/roe",
		"/api/jobs/x/runs",
		"/api/vulnerabilities/x",
		"/api/exploits/attempts/x",
	} {
		rec := get(h, path)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"error":"invalid`) {
			t.Errorf("GET %s = %d %s, want a 400 naming the bad id", path, rec.Code, rec.Body.String())
		}
	}
}

func TestNilStoresDegrade(t *testing.T) {
	h := New(Deps{}).Handler()
	for _, path := range []string{"/api/engagements/1/hosts", "/api/jobs", "/api/jobs/1/runs", "/api/alerts"} {
		if got := mustOK[items](t, h, path); got.Items == nil || len(got.Items) != 0 {
			t.Errorf("GET %s items = %v, want []", path, got.Items)
		}
	}
	if rec := get(h, "/api/engagements/1/report"); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("report without a builder = %d, want 503", rec.Code)
	}
	if sum := mustOK[map[string]any](t, h, "/api/analytics/summary"); len(sum) != 0 {
		t.Errorf("summary with nothing wired = %v, want {}", sum)
	}
	if conns := mustOK[items](t, New(Deps{Server: mcp.NewServer(zap.NewNop())}).Handler(), "/api/mcp-connections"); conns.Items == nil {
		t.Error("mcp-connections with an idle server is not an empty list")
	}
}

// flushRecorder signals each Flush so a test can sequence a live SSE stream.
type flushRecorder struct {
	*httptest.ResponseRecorder
	flushed chan struct{}
}

func (r *flushRecorder) Flush() {
	r.ResponseRecorder.Flush()
	select {
	case r.flushed <- struct{}{}:
	default:
	}
}

func TestActivityStreamLive(t *testing.T) {
	bus := events.NewMemBusWithDrain(nil, 10, events.DrainConfig{}, zap.NewNop())
	bus.Publish(events.ActivityEvent{Type: "tool_call", Source: "mcp", ToolName: "replayed", EngagementID: 7})
	bus.Publish(events.ActivityEvent{Type: "tool_call", Source: "mcp", ToolName: "other-engagement", EngagementID: 8})
	a := New(Deps{Bus: bus})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rec := &flushRecorder{httptest.NewRecorder(), make(chan struct{}, 1)}
	req := httptest.NewRequest(http.MethodGet, "/api/activity/stream?engagement_id=7&type=tool_call", nil).WithContext(ctx)
	done := make(chan struct{})
	go func() { a.activityStream(rec, req); close(done) }()

	<-rec.flushed // the replay is out and the subscription is live
	bus.Publish(events.ActivityEvent{Type: "tool_call", Source: "mcp", ToolName: "live", EngagementID: 7})
	<-rec.flushed
	cancel()
	<-done

	body := rec.Body.String()
	if !strings.Contains(body, `"replayed"`) || !strings.Contains(body, `"live"`) || strings.Contains(body, "other-engagement") {
		t.Errorf("stream = %q, want the replayed and live events of engagement 7 only", body)
	}
	if rec.Header().Get("X-Accel-Buffering") != "no" {
		t.Error("stream does not disable proxy buffering")
	}
}

// closedBus hands out an already-closed subscription, as a bus shutting down does.
type closedBus struct{ events.Bus }

func (closedBus) Subscribe(events.Filter) (<-chan events.ActivityEvent, func()) {
	ch := make(chan events.ActivityEvent)
	close(ch)
	return ch, func() {}
}
func (closedBus) Recent(events.Filter) []events.ActivityEvent { return nil }

// noFlush is a ResponseWriter that cannot stream.
type noFlush struct{ http.ResponseWriter }

func TestActivityStreamEnds(t *testing.T) {
	a := New(Deps{Bus: closedBus{}})
	rec := httptest.NewRecorder()
	a.activityStream(rec, httptest.NewRequest(http.MethodGet, "/api/activity/stream", nil)) // returns once the bus closes
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "text/event-stream" {
		t.Errorf("closed bus = %d %v", rec.Code, rec.Header())
	}

	rec = httptest.NewRecorder()
	a.activityStream(noFlush{rec}, httptest.NewRequest(http.MethodGet, "/api/activity/stream", nil))
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "streaming unsupported") {
		t.Errorf("non-flushing writer = %d %s, want 500", rec.Code, rec.Body.String())
	}
}
