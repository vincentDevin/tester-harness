package builtin

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/mcp"
	"tester-harness/internal/toolapi"

	"go.uber.org/zap"
)

func registerObjectiveTools(mcpServer *mcp.Server, pool *pgdb.Pool, bus events.Bus, logger *zap.Logger) {
	store := pgdb.NewObjectives(pool)

	addTool := toolapi.Tool{
		Name:             mcp.ToolAddObjective,
		ShortDescription: "Add a new OPPLAN objective to the active engagement plan.",
		Description: "Add a new OPPLAN objective. Phase must be one of recon|exploit|postex|… " +
			"(or any project-defined phase token). Status defaults to pending. depends_on is " +
			"an array of objective IDs that must complete before this one can start.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"title": map[string]interface{}{
					"type":        "string",
					"description": "Short imperative objective title (required), e.g. 'Map open ports on target.example.com'.",
				},
				"phase": map[string]interface{}{
					"type":        "string",
					"description": "Engagement phase tag, e.g. recon|exploit|postex|verify (required).",
				},
				"engagement_id": map[string]interface{}{
					"type":        "integer",
					"description": "Optional engagement id this objective belongs to. Leave unset until starts creating engagements.",
				},
				"depends_on": map[string]interface{}{
					"type":        "array",
					"description": "Optional list of objective IDs that must reach status=complete before this one starts.",
					"items":       map[string]interface{}{"type": "integer"},
				},
				"notes": map[string]interface{}{
					"type":        "string",
					"description": "Optional free-form notes (max ~1KB recommended).",
				},
			},
			"required": []string{"title", "phase"},
		},
	}
	mcpServer.RegisterTool(addTool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		if store == nil {
			return errResult("OPPLAN tools require Postgres. Set DATABASE_DSN or run via docker compose."), nil
		}
		title, _ := args["title"].(string)
		phase, _ := args["phase"].(string)
		notes, _ := args["notes"].(string)

		var engID *int64
		if v, ok := args["engagement_id"]; ok {
			if id, ok := toInt64(v); ok {
				engID = &id
			}
		}

		var deps []int64
		if raw, ok := args["depends_on"].([]interface{}); ok {
			for _, e := range raw {
				if id, ok := toInt64(e); ok {
					deps = append(deps, id)
				}
			}
		}

		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		out, err := store.Add(ctx, pgdb.Objective{
			Title: title, Phase: phase, EngagementID: engID, DependsOn: deps, Notes: notes,
		})
		if err != nil {
			logger.Warn("add_objective failed", zap.Error(err))
			return errResult(fmt.Sprintf("Failed to add objective: %v", err)), nil
		}
		if bus != nil {
			source, connID := sourceFromContext(ctx)
			engagementID := int64(0)
			if out.EngagementID != nil {
				engagementID = *out.EngagementID
			}
			bus.Publish(events.ActivityEvent{
				Type:         events.TypeObjectiveAdded,
				Source:       source,
				ConnID:       connID,
				Status:       events.StatusCompleted,
				ToolName:     mcp.ToolAddObjective,
				EngagementID: engagementID,
				Title:        out.Title,
				Payload: map[string]any{
					"objective_id": out.ID,
					"phase":        out.Phase,
					"status":       out.Status,
				},
			})
		}
		return jsonResult(map[string]interface{}{
			"id":      out.ID,
			"title":   out.Title,
			"phase":   out.Phase,
			"status":  out.Status,
			"message": fmt.Sprintf("Added objective #%d.", out.ID),
		}), nil
	})

	getTool := toolapi.Tool{
		Name:             mcp.ToolGetObjective,
		ShortDescription: "Get a single OPPLAN objective by ID.",
		Description:      "Fetch one objective by its integer id. Returns 404-style error if it doesn't exist.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"id": map[string]interface{}{
					"type":        "integer",
					"description": "Objective ID (required).",
				},
			},
			"required": []string{"id"},
		},
	}
	mcpServer.RegisterTool(getTool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		if store == nil {
			return errResult("OPPLAN tools require Postgres."), nil
		}
		id, ok := toInt64(args["id"])
		if !ok {
			return errResult("Missing or invalid `id`."), nil
		}
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		out, err := store.Get(ctx, id)
		if err != nil {
			return errResult(err.Error()), nil
		}
		return jsonResult(objectiveToMap(out)), nil
	})

	listTool := toolapi.Tool{
		Name:             mcp.ToolListObjectives,
		ShortDescription: "List OPPLAN objectives (optionally filtered).",
		Description: "Returns a JSON array of objectives. Filter by phase, status, " +
			"or engagement_id (any combination). The same table is auto-injected " +
			"into the agent's system prompt every iteration, so call this when you " +
			"need a JSON view rather than the rendered markdown.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"phase":         map[string]interface{}{"type": "string", "description": "Filter by phase tag."},
				"status":        map[string]interface{}{"type": "string", "description": "Filter by status: pending|in_progress|blocked|complete|ruled_out.", "enum": pgdb.ValidStatuses},
				"engagement_id": map[string]interface{}{"type": "integer", "description": "Filter by engagement id."},
			},
		},
	}
	mcpServer.RegisterTool(listTool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		if store == nil {
			return errResult("OPPLAN tools require Postgres."), nil
		}
		filter := pgdb.ListFilter{}
		if v, _ := args["phase"].(string); v != "" {
			filter.Phase = v
		}
		if v, _ := args["status"].(string); v != "" {
			filter.Status = v
		}
		if v, ok := args["engagement_id"]; ok {
			if id, ok := toInt64(v); ok {
				filter.EngagementID = &id
			}
		}
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		rows, err := store.List(ctx, filter)
		if err != nil {
			return errResult(err.Error()), nil
		}
		out := make([]map[string]interface{}, 0, len(rows))
		for _, r := range rows {
			out = append(out, objectiveToMap(r))
		}
		return jsonResult(map[string]interface{}{"count": len(out), "objectives": out}), nil
	})

	updateTool := toolapi.Tool{
		Name:             mcp.ToolUpdateObjective,
		ShortDescription: "Update an OPPLAN objective's status (and optionally notes).",
		Description: "Flip an objective's status and optionally append/replace notes. " +
			"Status must be one of: pending|in_progress|blocked|complete|ruled_out. " +
			"Use ruled_out (not complete) when an objective is dropped because it's " +
			"no longer applicable — this preserves the audit trail for the verification gate.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"id":     map[string]interface{}{"type": "integer", "description": "Objective ID (required)."},
				"status": map[string]interface{}{"type": "string", "description": "New status (required).", "enum": pgdb.ValidStatuses},
				"notes":  map[string]interface{}{"type": "string", "description": "Optional new notes; pass to overwrite, omit to leave unchanged."},
			},
			"required": []string{"id", "status"},
		},
	}
	mcpServer.RegisterTool(updateTool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		if store == nil {
			return errResult("OPPLAN tools require Postgres."), nil
		}
		id, ok := toInt64(args["id"])
		if !ok {
			return errResult("Missing or invalid `id`."), nil
		}
		status, _ := args["status"].(string)
		if strings.TrimSpace(status) == "" {
			return errResult("Missing `status`."), nil
		}
		var notesPtr *string
		if v, ok := args["notes"]; ok {
			s, _ := v.(string)
			notesPtr = &s
		}
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		out, err := store.Update(ctx, id, status, notesPtr)
		if err != nil {
			return errResult(err.Error()), nil
		}
		if bus != nil {
			source, connID := sourceFromContext(ctx)
			engagementID := int64(0)
			if out.EngagementID != nil {
				engagementID = *out.EngagementID
			}
			bus.Publish(events.ActivityEvent{
				Type:         events.TypeObjectiveUpdated,
				Source:       source,
				ConnID:       connID,
				Status:       events.StatusCompleted,
				ToolName:     mcp.ToolUpdateObjective,
				EngagementID: engagementID,
				Title:        out.Title,
				Payload: map[string]any{
					"objective_id": out.ID,
					"new_status":   out.Status,
					"phase":        out.Phase,
				},
			})
		}
		return jsonResult(objectiveToMap(out)), nil
	})

	logger.Info("OPPLAN objective tools registered",
		zap.Strings("tools", []string{
			mcp.ToolAddObjective,
			mcp.ToolGetObjective,
			mcp.ToolListObjectives,
			mcp.ToolUpdateObjective,
		}),
		zap.Bool("postgres_available", store != nil),
	)
}

func objectiveToMap(o pgdb.Objective) map[string]interface{} {
	m := map[string]interface{}{
		"id":         o.ID,
		"title":      o.Title,
		"phase":      o.Phase,
		"status":     o.Status,
		"depends_on": o.DependsOn,
		"notes":      o.Notes,
		"created_at": o.CreatedAt,
		"updated_at": o.UpdatedAt,
	}
	if o.EngagementID != nil {
		m["engagement_id"] = *o.EngagementID
	}
	return m
}

func toInt64(v interface{}) (int64, bool) {
	switch x := v.(type) {
	case int64:
		return x, true
	case int:
		return int64(x), true
	case int32:
		return int64(x), true
	case float64:
		return int64(x), true
	case string:
		n, err := strconv.ParseInt(x, 10, 64)
		if err != nil {
			return 0, false
		}
		return n, true
	}
	return 0, false
}

func errResult(msg string) *toolapi.ToolResult {
	return &toolapi.ToolResult{
		Content: []toolapi.Content{{Type: "text", Text: msg}},
		IsError: true,
	}
}

func jsonResult(v interface{}) *toolapi.ToolResult {
	body, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return errResult(fmt.Sprintf("internal: marshal result: %v", err))
	}
	return &toolapi.ToolResult{
		Content: []toolapi.Content{{Type: "text", Text: string(body)}},
		IsError: false,
	}
}
