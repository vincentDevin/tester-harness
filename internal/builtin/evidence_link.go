package builtin

import (
	"context"
	"fmt"
	"tester-harness/internal/mcp"
	"time"

	pgdb "tester-harness/internal/database/postgres"

	"go.uber.org/zap"
)

const (
	defaultEvidenceLinkLimit    = 10
	defaultEvidenceLinkLookback = 30 * time.Minute
	evidenceLinkBudget          = 5 * time.Second
)

func controlPlaneTools() []string {
	out := make([]string, 0, len(mcp.BuiltinToolNames()))
	for _, name := range mcp.BuiltinToolNames() {
		if name == mcp.ToolTmuxSend || name == mcp.ToolTmuxCapture {
			continue
		}
		out = append(out, name)
	}
	return out
}

func linkEvidenceToFinding(
	ctx context.Context,
	runs *pgdb.ToolRuns,
	engagementID, findingID int64,
	limit int,
	lookback time.Duration,
	logger *zap.Logger,
) int {
	if runs == nil || engagementID == 0 || findingID == 0 {
		return 0
	}
	if limit <= 0 {
		limit = defaultEvidenceLinkLimit
	}
	if lookback <= 0 {
		lookback = defaultEvidenceLinkLookback
	}

	linkCtx, cancel := context.WithTimeout(ctx, evidenceLinkBudget)
	defer cancel()

	candidates, err := runs.LinkableRuns(linkCtx, pgdb.LinkableRunsInput{
		EngagementID: engagementID,
		Since:        time.Now().Add(-lookback),
		Limit:        limit,
		ExcludeTools: controlPlaneTools(),
	})
	if err != nil {
		logger.Warn("evidence linking: could not resolve candidate tool runs",
			zap.Int64("finding_id", findingID), zap.Int64("engagement_id", engagementID), zap.Error(err))
		return 0
	}
	if len(candidates) == 0 {
		return 0
	}

	linked, err := runs.LinkFindingToRuns(linkCtx, findingID, candidates)
	if err != nil {
		logger.Warn("evidence linking: failed to attach tool runs",
			zap.Int64("finding_id", findingID), zap.Int("candidates", len(candidates)), zap.Error(err))
		return 0
	}

	logger.Info("evidence linked to finding",
		zap.Int64("finding_id", findingID),
		zap.Int64("engagement_id", engagementID),
		zap.Int("linked_runs", linked),
	)
	return linked
}

func evidenceLinkNote(linked int) string {
	switch linked {
	case 0:
		return "\n\nNo tool runs were available to attach as evidence. Record the supporting output before relying on this finding in a report."
	case 1:
		return "\n\n1 recent tool run was attached as supporting evidence (by recency, not by proof — confirm it supports the finding)."
	default:
		return fmt.Sprintf("\n\n%d recent tool runs were attached as supporting evidence (by recency, not by proof — confirm they support the finding).", linked)
	}
}
