package metrics

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/testkit/pgtest"
)

func TestServeHTTPAggregatesPG(t *testing.T) {
	t.Parallel()
	dsn := pgtest.Acquire(t)
	ctx := context.Background()
	pool, err := pgdb.New(ctx, dsn, zap.NewNop())
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	t.Cleanup(pool.Close)
	store := pgdb.NewActivityEvents(pool)

	core, logs := observer.New(zap.WarnLevel)
	h := New(nil, store, nil, nil, "v-test", zap.New(core))

	// Empty table: no per-type family, zeroed "today" gauges.
	body := scrape(t, h)
	if strings.Contains(body, "harness_activity_events{") {
		t.Errorf("empty table emitted per-type series:\n%s", body)
	}
	for _, want := range []string{
		"harness_tool_calls_today 0\n", "harness_tool_success_rate_pct 0\n", "harness_findings_today 0\n",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q:\n%s", want, body)
		}
	}

	for _, in := range []pgdb.ActivityEventInsert{
		{EventType: events.TypeToolCall, Source: events.SourceAgent, ToolName: "nmap", Status: events.StatusCompleted},
		{EventType: events.TypeToolCall, Source: events.SourceAgent, ToolName: "nmap", Status: events.StatusCompleted},
		{EventType: events.TypeToolCall, Source: events.SourceAgent, ToolName: "nmap", Status: events.StatusCompleted},
		{EventType: events.TypeToolCall, Source: events.SourceAgent, ToolName: "nmap", Status: events.StatusFailed},
		{EventType: events.TypeVulnerabilityRecorded, Source: events.SourceAgent, Title: "xss", Severity: "high"},
		{EventType: "llm_call", Source: events.SourceAgent},
	} {
		if err := store.Insert(ctx, in); err != nil {
			t.Fatalf("insert: %v", err)
		}
	}

	body = scrape(t, h)
	for _, want := range []string{
		"# TYPE harness_activity_events gauge\n",
		`harness_activity_events{type="llm_call"} 1` + "\n",
		`harness_activity_events{type="tool_call"} 4` + "\n",
		`harness_activity_events{type="vulnerability_recorded"} 1` + "\n",
		"harness_tool_calls_today 4\n",
		"harness_tool_calls_failed_today 1\n",
		"harness_tool_success_rate_pct 75\n",
		"harness_findings_today 1\n",
		"harness_calls_per_min ", // trailing-60s window uses the DB clock; presence only
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q:\n%s", want, body)
		}
	}
	llm := strings.Index(body, `{type="llm_call"}`)
	tool := strings.Index(body, `{type="tool_call"}`)
	vuln := strings.Index(body, `{type="vulnerability_recorded"}`)
	if llm >= tool || tool >= vuln {
		t.Errorf("per-type series not sorted:\n%s", body)
	}

	// A dead store drops the aggregate families but still serves.
	pool.Close()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body = rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, `harness_build_info{version="v-test"} 1`) {
		t.Fatalf("dead store: status %d body:\n%s", rec.Code, body)
	}
	if strings.Contains(body, "harness_activity_events") || strings.Contains(body, "harness_tool_calls_today") {
		t.Errorf("dead store still emitted aggregates:\n%s", body)
	}
	for _, msg := range []string{"metrics: CountByType failed", "metrics: summary failed"} {
		if n := logs.FilterMessage(msg).Len(); n != 1 {
			t.Errorf("%q logged %d times, want 1", msg, n)
		}
	}
}
