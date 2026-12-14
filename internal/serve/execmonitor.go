package serve

import (
	"context"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/mcp"
	"tester-harness/internal/redact"
)

// execMonitorTimeout bounds each persistence call made from the tool-call path.
const execMonitorTimeout = 5 * time.Second

// execMonitor adapts the Postgres tool-execution store to the MCP server's
// context-free MonitorStorage, bounding every call with a timeout.
type execMonitor struct {
	store *pgdb.ToolExecutions
}

// newExecMonitor returns nil when there is no store, so the server keeps its
// in-memory bookkeeping. Arguments and results are redacted before they are
// written.
func newExecMonitor(store *pgdb.ToolExecutions, r *redact.Redactor) mcp.MonitorStorage {
	if store == nil {
		return nil
	}
	if r != nil {
		store.SetArgRedactor(func(tool string, args map[string]any) map[string]any {
			return r.MaskCredentialsDeep(r.MaskArgs(tool, args))
		})
		store.SetResultRedactor(r.MaskText)
	}
	return execMonitor{store: store}
}

func bounded() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), execMonitorTimeout)
}

func (m execMonitor) SaveToolExecution(exec *mcp.ToolExecution) error {
	ctx, cancel := bounded()
	defer cancel()
	return m.store.SaveToolExecution(ctx, exec)
}

func (m execMonitor) LoadToolExecutions() ([]*mcp.ToolExecution, error) {
	ctx, cancel := bounded()
	defer cancel()
	return m.store.LoadToolExecutions(ctx)
}

func (m execMonitor) GetToolExecution(id string) (*mcp.ToolExecution, error) {
	ctx, cancel := bounded()
	defer cancel()
	return m.store.GetToolExecution(ctx, id)
}

func (m execMonitor) SaveToolStats(toolName string, stats *mcp.ToolStats) error {
	ctx, cancel := bounded()
	defer cancel()
	return m.store.SaveToolStats(ctx, toolName, stats)
}

func (m execMonitor) LoadToolStats() (map[string]*mcp.ToolStats, error) {
	ctx, cancel := bounded()
	defer cancel()
	return m.store.LoadToolStats(ctx)
}

func (m execMonitor) UpdateToolStats(toolName string, totalCalls, successCalls, failedCalls int, lastCallTime *time.Time) error {
	ctx, cancel := bounded()
	defer cancel()
	return m.store.UpdateToolStats(ctx, toolName, totalCalls, successCalls, failedCalls, lastCallTime)
}
