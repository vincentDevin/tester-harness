package builtin

import (
	"context"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/detevents"
	"tester-harness/internal/mcp"
	"tester-harness/internal/toolapi"

	"go.uber.org/zap"
)

// registerSelfDetectabilityTool reports, for an engagement, how detectable the
// harness's own activity was: which imported detection rules its recorded
// traffic would have tripped and which of its own footprint indicators appear
// in that traffic, under the active opsec posture. Deterministic; a report,
// never evasion.
func registerSelfDetectabilityTool(server *mcp.Server, collector *detevents.Collector, packs *pgdb.DetectionPacks, logger *zap.Logger) {
	if server == nil {
		return
	}
	if logger == nil {
		logger = zap.NewNop()
	}
	tool := toolapi.Tool{
		Name:             mcp.ToolSelfDetectability,
		ShortDescription: "Report how detectable this engagement's own activity was.",
		Description: "For an engagement, report which imported detection rules its own recorded traffic would " +
			"have tripped, and which of the harness's declared footprint indicators appear in that traffic, " +
			"under the active opsec posture (a UA-normalizing posture is reported as suppressing the tool " +
			"user-agent tell). It is deterministic and a report only — never automatic evasion; the operator " +
			"decides what to change. Needs recorded HTTP evidence, and imported detection packs for the rule side.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"engagement_id": map[string]interface{}{"type": "integer", "description": "Engagement to assess (required)."},
			},
			"required": []string{"engagement_id"},
		},
	}

	server.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		if collector == nil || packs == nil {
			return errResult("Self-detectability needs Postgres (recorded evidence and imported rules)."), nil
		}
		engID, ok := toInt64(args["engagement_id"])
		if !ok || engID <= 0 {
			return errResult("Missing or invalid `engagement_id`."), nil
		}
		rep, err := collector.SelfDetectability(ctx, packs, engID)
		if err != nil {
			return errResult(err.Error()), nil
		}
		logger.Debug("self-detectability assessed", zap.Int64("engagement_id", engID),
			zap.Int("rule_hits", len(rep.RuleHits)), zap.Int("footprint_hits", len(rep.FootprintHits)))
		return jsonResult(rep), nil
	})
}
