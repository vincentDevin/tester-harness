package builtin

import (
	"context"

	"tester-harness/internal/attck/grid"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"

	"go.uber.org/zap"
)

// registerCoverageGridTool exposes an engagement's ATT&CK coverage grid: per
// technique, what exercised it and whether the defender saw it. Read-only.
func registerCoverageGridTool(server *mcp.Server, stores grid.Stores, logger *zap.Logger) {
	if server == nil {
		return
	}
	if logger == nil {
		logger = zap.NewNop()
	}
	tool := toolapi.Tool{
		Name:             mcp.ToolCoverageGrid,
		ShortDescription: "An engagement's ATT&CK coverage grid: what was exercised and what the defender detected.",
		Description: "Return the ATT&CK coverage grid of an engagement (default: the bound one). Each cell is a technique " +
			"in the campaign (planned, or tagged by a finding or attempt) with its state — not_attempted, detected, missed, " +
			"partial or unknown — the observations that exercised it (observation_ids) and their kinds (exploit_attempt, " +
			"beacon_test, tool_run), so a detected benign canary is not mistaken for a detected exploit. Unknown is never a " +
			"gap: it means no conclusive verdict. Adjudicate an observation with `adjudicate`. Read-only.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"engagement_id": map[string]interface{}{"type": "integer", "description": "Engagement to chart; defaults to the bound engagement."},
			},
		},
	}

	server.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		if stores.Observations == nil {
			return errResult("The coverage grid requires Postgres."), nil
		}
		engID, ok := toInt64(args["engagement_id"])
		if !ok {
			engID, _, _ = sandbox.AttributionFromContext(ctx)
		}
		if engID <= 0 {
			return errResult("Pass `engagement_id`, or bind an engagement with start_engagement first."), nil
		}
		g := grid.ForEngagement(ctx, stores, engID)
		logger.Debug("coverage grid read", zap.Int64("engagement_id", engID), zap.Int("cells", len(g.Cells)))
		return jsonResult(g), nil
	})
}
