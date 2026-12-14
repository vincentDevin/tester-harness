package builtin

import (
	"context"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/mcp"
	"tester-harness/internal/toolapi"
)

// registerLessonTools exposes the loop's read-only lesson view. Proposing and
// adopting are operator actions with no agent tool at all: an agent may see
// what the loop proposes, never adopt it.
func registerLessonTools(server *mcp.Server, lessons *pgdb.Lessons) {
	if server == nil || lessons == nil {
		return
	}
	server.RegisterTool(toolapi.Tool{
		Name:             mcp.ToolListLessonCandidates,
		ShortDescription: "List the methodology lessons the loop proposes from recorded outcomes.",
		Description: "Lists derived lesson candidates and their status with the supporting evidence and the " +
			"proposed methodology change. Read-only: adoption is an operator action gated by a held-out " +
			"benchmark and a signed adoption by an identity other than the proposer, and has no tool.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"status":           map[string]interface{}{"type": "string", "enum": []string{pgdb.LessonCandidate, pgdb.LessonProposed, pgdb.LessonAdopted, pgdb.LessonRejected, pgdb.LessonRolledBack}},
				"surface":          map[string]interface{}{"type": "string", "description": "Only lessons for this methodology surface."},
				"limit":            map[string]interface{}{"type": "integer", "description": "Maximum lessons (default 100)."},
				"learning_enabled": map[string]interface{}{"type": "boolean", "description": "Echo the deployment's learning flag on the result."},
			},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		var filter pgdb.LessonFilter
		if s, ok := args["status"].(string); ok {
			filter.Status = s
		}
		if s, ok := args["surface"].(string); ok {
			filter.Surface = s
		}
		if n, ok := toInt64(args["limit"]); ok {
			filter.Limit = int(n)
		}
		items, err := lessons.List(ctx, filter)
		if err != nil {
			return errResult(err.Error()), nil
		}
		return jsonResult(map[string]any{
			"lessons": items, "count": len(items), "learning_enabled": lessons.LearningEnabled(),
		}), nil
	})
}
