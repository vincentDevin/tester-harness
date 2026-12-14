package metrics

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"tester-harness/internal/events"
	"tester-harness/internal/mcp"
)

func TestServeHTTPWithBusNoStore(t *testing.T) {
	bus := events.NewMemBusWithDrain(nil, 10, events.DrainConfig{}, zap.NewNop())
	h := New(bus, nil, nil, time.UTC, "test-version", zap.NewNop())

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))

	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Errorf("content-type = %q, want a text/plain exposition", ct)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `harness_build_info{version="test-version"} 1`) {
		t.Errorf("missing build_info:\n%s", body)
	}
	if !strings.Contains(body, "# TYPE harness_activity_published_total counter") {
		t.Errorf("missing bus counter:\n%s", body)
	}
	// server is nil -> connection gauge omitted; store is nil -> today gauges omitted.
	if strings.Contains(body, "harness_mcp_connections") {
		t.Errorf("nil server: mcp_connections should be omitted:\n%s", body)
	}
	if strings.Contains(body, "harness_findings_today") {
		t.Errorf("nil store: today gauges should be omitted:\n%s", body)
	}
}

func TestPromWriterFormatsAndEscapes(t *testing.T) {
	var b strings.Builder
	w := promWriter{b: &b}
	w.counter("x_total", "a help line", 42)
	w.series("x_total", map[string]string{"k": `v"1`}, 7)
	out := b.String()
	if !strings.Contains(out, "# TYPE x_total counter") {
		t.Errorf("missing TYPE line:\n%s", out)
	}
	if !strings.Contains(out, "x_total 42") {
		t.Errorf("missing value line:\n%s", out)
	}
	if !strings.Contains(out, `x_total{k="v\"1"} 7`) {
		t.Errorf("label not escaped:\n%s", out)
	}
}

func TestFormatValue(t *testing.T) {
	if formatValue(3.14) != "3.14" || formatValue(42) != "42" {
		t.Errorf("formatValue wrong: %q %q", formatValue(3.14), formatValue(42))
	}
}

// plainBus is an events.Bus without a Stats method.
type plainBus struct{}

func (plainBus) Publish(events.ActivityEvent) {}
func (plainBus) Subscribe(events.Filter) (<-chan events.ActivityEvent, func()) {
	return make(chan events.ActivityEvent), func() {}
}
func (plainBus) Recent(events.Filter) []events.ActivityEvent { return nil }

func scrape(t *testing.T, h http.Handler) string {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	return rec.Body.String()
}

func TestNewDefaults(t *testing.T) {
	t.Parallel()
	h := New(nil, nil, nil, nil, "", nil)
	if h.loc != time.UTC {
		t.Errorf("loc = %v, want UTC", h.loc)
	}
	if h.logger == nil {
		t.Error("nil logger was not replaced")
	}
	loc := time.FixedZone("test", 3600)
	if got := New(nil, nil, nil, loc, "", nil).loc; got != loc {
		t.Errorf("explicit loc replaced: %v", got)
	}
}

func TestServeHTTPWithServerWithoutStats(t *testing.T) {
	t.Parallel()
	body := scrape(t, New(plainBus{}, nil, mcp.NewServer(zap.NewNop()), nil, "v", nil))
	if !strings.Contains(body, "# TYPE harness_mcp_connections gauge\nharness_mcp_connections 0\n") {
		t.Errorf("missing connection gauge:\n%s", body)
	}
	if strings.Contains(body, "harness_activity_published_total") {
		t.Errorf("bus without Stats emitted bus counters:\n%s", body)
	}
}

func TestSortedKeys(t *testing.T) {
	t.Parallel()
	got := sortedKeys(map[string]int64{"tool_call": 1, "auth_failed": 2, "llm_call": 3})
	if strings.Join(got, ",") != "auth_failed,llm_call,tool_call" {
		t.Errorf("sortedKeys = %v", got)
	}
	if got := sortedKeys(nil); len(got) != 0 {
		t.Errorf("sortedKeys(nil) = %v", got)
	}
}

func TestPromWriterSeriesAndEscapes(t *testing.T) {
	t.Parallel()
	var b strings.Builder
	w := promWriter{b: &b}
	w.gauge("g", "line one\nback\\slash", 1.5)
	w.series("s", nil, 2)
	w.series("s", map[string]string{"b": "x\\y\nz", "a": "1"}, 3)
	want := "# HELP g line one\\nback\\\\slash\n" +
		"# TYPE g gauge\n" +
		"g 1.5\n" +
		"s 2\n" +
		"s{a=\"1\",b=\"x\\\\y\\nz\"} 3\n"
	if got := b.String(); got != want {
		t.Errorf("exposition:\n%s\nwant:\n%s", got, want)
	}
}
