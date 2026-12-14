package serve

import (
	"context"
	"tester-harness/internal/mcp"
	"time"

	"tester-harness/internal/governor"

	"go.uber.org/zap"
)

// toolCallCounter is the part of the activity store ceiling seeding needs.
type toolCallCounter interface {
	ToolCallCounts(ctx context.Context, exclude []string) (map[int64]int, error)
}

// seedGovernor restores the per-engagement call counts from the activity log
// so the ceiling survives a restart. Control-plane tools bypass the governor,
// so they're excluded. A failure is logged and the counts start from zero.
func seedGovernor(ctx context.Context, store toolCallCounter, gov *governor.Governor, log *zap.Logger) {
	if store == nil || gov == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	counts, err := store.ToolCallCounts(ctx, mcp.BuiltinToolNames())
	if err != nil {
		log.Warn("governor: could not restore per-engagement call counts; ceilings start from zero", zap.Error(err))
		return
	}
	gov.Seed(counts)
	if len(counts) > 0 {
		log.Info("governor: restored per-engagement call counts", zap.Int("engagements", len(counts)))
	}
}
