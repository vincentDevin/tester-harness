package builtin

import (
	"context"
	"fmt"
	"strings"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/mcp"
	"tester-harness/internal/opsecprofile"
	"tester-harness/internal/toolapi"

	"go.uber.org/zap"
)

// registerSetEngagementOpsec exposes changing an engagement's opsec posture
// mid-engagement. The change applies from the next tool call and is recorded
// as an activity event.
func registerSetEngagementOpsec(mcpServer *mcp.Server, store *pgdb.Engagements, bus events.Bus, logger *zap.Logger) {
	tool := toolapi.Tool{
		Name:             mcp.ToolSetEngagementOpsec,
		ShortDescription: "Change an engagement's opsec posture (applies from the next tool call).",
		Description: "Set the opsec posture preset for an engagement: off | normal | stealth | paranoid " +
			"(pacing between tool calls, a per-engagement call ceiling for paranoid, and User-Agent normalization). " +
			"The effective posture for each call is the strictest of the engagement's, its role's and the client " +
			"role's, so lowering the engagement posture never drops below what a role requires; a global " +
			"HARNESS_OPSEC supersedes all of them. The change is recorded as an activity event.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"engagement_id": map[string]interface{}{"type": "integer", "description": "Engagement to change."},
				"posture":       map[string]interface{}{"type": "string", "enum": opsecprofile.Postures(), "description": "The new posture preset."},
			},
			"required": []string{"engagement_id", "posture"},
		},
	}
	mcpServer.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		if store == nil {
			return errResult("Engagement tools require Postgres. Set DATABASE_DSN or run via docker compose."), nil
		}
		id, err := coerceInt64(args["engagement_id"])
		if err != nil || id <= 0 {
			return errResult("engagement_id must be a positive integer."), nil
		}
		name, _ := args["posture"].(string)
		posture, ok := opsecprofile.PostureFor(name)
		if !ok {
			return errResult(fmt.Sprintf("Unknown opsec posture %q. Use one of: %s.", name, strings.Join(opsecprofile.Postures(), ", "))), nil
		}

		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		prev, err := store.SetOpsec(ctx, id, posture.Name)
		if err != nil {
			logger.Warn("set_engagement_opsec failed", zap.Int64("engagement_id", id), zap.Error(err))
			return errResult(fmt.Sprintf("Failed to set the opsec posture: %v", err)), nil
		}
		if prev == "" {
			prev = "unset"
		}

		if bus != nil {
			source, connID := eventOrigin(ctx)
			bus.Publish(events.ActivityEvent{
				Type:         events.TypeOpsecPostureChanged,
				Source:       source,
				ConnID:       connID,
				Status:       events.StatusCompleted,
				EngagementID: id,
				Title:        fmt.Sprintf("opsec posture %s → %s", prev, posture.Name),
				Payload:      map[string]any{"from": prev, "to": posture.Name},
			})
		}

		msg := fmt.Sprintf("Engagement %d opsec posture: %s → %s (%s). Applies from the next tool call; the effective "+
			"posture is the strictest of the engagement's, its role's and the client role's.", id, prev, posture.Name, posture.Label)
		if gp, set := opsecprofile.ResolveGlobal(); set {
			msg += fmt.Sprintf(" Note: global HARNESS_OPSEC=%q is set and supersedes it.", gp.Name)
		}
		return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: msg}}}, nil
	})
}
