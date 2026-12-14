// Package metrics renders a hand-rolled Prometheus text-exposition /metrics
// endpoint (no prometheus/client_golang dependency) from the in-memory activity
// bus counters, the live MCP connection count, and a few cheap activity_events
// aggregates.
package metrics

import (
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/mcp"

	"go.uber.org/zap"
)

// Handler serves GET /metrics.
type Handler struct {
	bus     events.Bus
	store   *pgdb.ActivityEvents
	server  *mcp.Server
	loc     *time.Location
	version string
	logger  *zap.Logger
}

// New wires the bus (runtime counters), store (aggregate gauges), MCP server
// (live connection count), the "today" timezone, and the build version.
func New(bus events.Bus, store *pgdb.ActivityEvents, server *mcp.Server, loc *time.Location, version string, logger *zap.Logger) *Handler {
	if loc == nil {
		loc = time.UTC
	}
	if logger == nil {
		logger = zap.NewNop()
	}
	return &Handler{bus: bus, store: store, server: server, loc: loc, version: version, logger: logger}
}

type statsProvider interface{ Stats() events.Stats }

// ServeHTTP writes the Prometheus exposition. Aggregate-query failures degrade
// gracefully: the affected metric family is simply omitted.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var b strings.Builder
	pw := promWriter{b: &b}

	pw.info("harness_build_info", "Build/version info (value is always 1).", map[string]string{"version": h.version})

	if sp, ok := h.bus.(statsProvider); ok {
		s := sp.Stats()
		pw.counter("harness_activity_published_total", "Total activity events published to the bus.", float64(s.Published))
		pw.counter("harness_activity_dropped_fanout_total", "Events dropped because a live subscriber buffer was full.", float64(s.FanoutDropped))
		pw.counter("harness_activity_dropped_sink_total", "Events dropped because the durable sink queue was full (Postgres stalled).", float64(s.EnqueueDropped))
		pw.counter("harness_activity_sink_handled_total", "Events accepted by the durable sink.", float64(s.SinkHandled))
		pw.counter("harness_activity_persist_failed_total", "Durable sink write failures.", float64(s.PersistFailed))
		pw.counter("harness_activity_durable_failed_total", "Activity events that had to be written at once and could not be.", float64(s.DurableFailed))
		pw.counter("harness_activity_batches_flushed_total", "Durable sink batch flushes.", float64(s.BatchesFlushed))
		pw.gauge("harness_activity_queue_len", "Current durable-sink queue depth.", float64(s.QueueLen))
		pw.gauge("harness_activity_queue_cap", "Durable-sink queue capacity.", float64(s.QueueCap))
		pw.gauge("harness_activity_subscribers", "Live event subscriber count.", float64(s.Subscribers))
		pw.gauge("harness_activity_ring_len", "Replay ring-buffer length.", float64(s.RingLen))
	}

	if h.server != nil {
		pw.gauge("harness_mcp_connections", "Live inbound MCP connections.", float64(len(h.server.ListConnections())))
	}

	if h.store != nil {
		ctx := r.Context()

		if counts, err := h.store.CountByType(ctx); err != nil {
			h.logger.Warn("metrics: CountByType failed", zap.Error(err))
		} else if len(counts) > 0 {
			pw.header("harness_activity_events", "gauge", "Current rows in activity_events by type (gauge; retention-pruned).")
			for _, t := range sortedKeys(counts) {
				pw.series("harness_activity_events", map[string]string{"type": t}, float64(counts[t]))
			}
		}

		if sum, err := h.store.Summary(ctx, h.loc); err != nil {
			h.logger.Warn("metrics: summary failed", zap.Error(err))
		} else {
			pw.gauge("harness_tool_calls_today", "Tool calls today.", float64(sum.ToolCallsToday))
			pw.gauge("harness_tool_calls_failed_today", "Failed tool calls today.", float64(sum.ToolCallsFailedToday))
			pw.gauge("harness_tool_success_rate_pct", "Tool-call success rate today (percent).", sum.SuccessRatePct)
			pw.gauge("harness_calls_per_min", "Tool calls in the trailing 60s.", float64(sum.CallsPerMin))
			pw.gauge("harness_findings_today", "Findings recorded today.", float64(sum.FindingsToday))
		}
	}

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = w.Write([]byte(b.String()))
}

func sortedKeys(m map[string]int64) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// promWriter emits Prometheus text-exposition lines into a strings.Builder.
type promWriter struct{ b *strings.Builder }

func (w promWriter) header(name, typ, help string) {
	w.b.WriteString("# HELP ")
	w.b.WriteString(name)
	w.b.WriteByte(' ')
	w.b.WriteString(escapeHelp(help))
	w.b.WriteByte('\n')
	w.b.WriteString("# TYPE ")
	w.b.WriteString(name)
	w.b.WriteByte(' ')
	w.b.WriteString(typ)
	w.b.WriteByte('\n')
}

func (w promWriter) counter(name, help string, v float64) { w.single(name, "counter", help, v) }
func (w promWriter) gauge(name, help string, v float64)   { w.single(name, "gauge", help, v) }

func (w promWriter) single(name, typ, help string, v float64) {
	w.header(name, typ, help)
	w.b.WriteString(name)
	w.b.WriteByte(' ')
	w.b.WriteString(formatValue(v))
	w.b.WriteByte('\n')
}

func (w promWriter) info(name, help string, labels map[string]string) {
	w.header(name, "gauge", help)
	w.series(name, labels, 1)
}

func (w promWriter) series(name string, labels map[string]string, v float64) {
	w.b.WriteString(name)
	if len(labels) > 0 {
		w.b.WriteByte('{')
		keys := make([]string, 0, len(labels))
		for k := range labels {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for i, k := range keys {
			if i > 0 {
				w.b.WriteByte(',')
			}
			w.b.WriteString(k)
			w.b.WriteString(`="`)
			w.b.WriteString(escapeLabel(labels[k]))
			w.b.WriteByte('"')
		}
		w.b.WriteByte('}')
	}
	w.b.WriteByte(' ')
	w.b.WriteString(formatValue(v))
	w.b.WriteByte('\n')
}

func formatValue(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) }

func escapeHelp(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	return strings.ReplaceAll(s, "\n", `\n`)
}

func escapeLabel(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return strings.ReplaceAll(s, "\n", `\n`)
}
