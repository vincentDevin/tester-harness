package builtin

import (
	"context"
	"encoding/json"
	"fmt"

	"tester-harness/internal/capability"
	"tester-harness/internal/mcp"
	"tester-harness/internal/toolapi"
)

// registerCapabilityTools exposes the capability layer's staging and read
// surface. Adopt, reject and rollback are operator-signed actions with no
// agent tool at all.
func registerCapabilityTools(server *mcp.Server, svc *capability.Service) {
	if server == nil || svc == nil {
		return
	}
	server.RegisterTool(toolapi.Tool{
		Name:             mcp.ToolStageCapabilityRevision,
		ShortDescription: "Stage a data-only capability revision (tool metadata, skill doc, prompt fragment) for operator review.",
		Description: "Stages a versioned capability-layer revision with provenance and a diff against the active revision. " +
			"Kinds: tool (existing tool description/short_description), skill (a skill document) or prompt (a prompt fragment). " +
			"The immutable safety surfaces (scope, authorization, RoE, approval, redaction, intercept, egress, sandbox, audit chain) " +
			"are refused. Nothing applies until an operator signs its adoption; an operator may reject or roll it back.",
		InputSchema: map[string]interface{}{
			"type":     "object",
			"required": []string{"kind", "name", "content"},
			"properties": map[string]interface{}{
				"kind": map[string]interface{}{"type": "string", "enum": capability.Kinds},
				"name": map[string]interface{}{"type": "string", "description": "Capability name: an existing tool name, or a skill/prompt name."},
				"content": map[string]interface{}{"type": "object",
					"description": "tool: {description, short_description}; skill/prompt: {content}. Other keys are refused.",
					"properties": map[string]interface{}{
						"description":       map[string]interface{}{"type": "string"},
						"short_description": map[string]interface{}{"type": "string"},
						"content":           map[string]interface{}{"type": "string"},
					}},
				"lesson_id":     map[string]interface{}{"type": "integer", "description": "Confirmed lesson that produced this revision."},
				"engagement_id": map[string]interface{}{"type": "integer", "description": "Closed engagement outcome that produced this revision."},
				"rationale":     map[string]interface{}{"type": "string"},
			},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		kind, _ := args["kind"].(string)
		name, _ := args["name"].(string)
		rawContent, err := capabilityContent(args["content"])
		if err != nil {
			return errResult(err.Error()), nil
		}
		lessonID, _ := toInt64(args["lesson_id"])
		engagementID, _ := toInt64(args["engagement_id"])
		rationale, _ := args["rationale"].(string)
		manifestRaw, err := json.Marshal(map[string]any{
			"schema_version": capability.SchemaVersion,
			"kind":           kind,
			"name":           name,
			"content":        rawContent,
			"provenance": capability.Provenance{
				LessonID: lessonID, EngagementID: engagementID, Rationale: rationale,
			},
		})
		if err != nil {
			return errResult(err.Error()), nil
		}
		rev, err := svc.StageRaw(ctx, manifestRaw, "agent")
		if err != nil {
			return errResult(err.Error()), nil
		}
		return jsonResult(rev), nil
	})

	server.RegisterTool(toolapi.Tool{
		Name:             mcp.ToolListCapabilityRevisions,
		ShortDescription: "List capability-layer revisions and what is active.",
		Description: "Lists staged, active, superseded, rejected, rolled-back and failed capability revisions, " +
			"newest first, plus the revisions currently swapped into the running layer. Read-only; adoption, " +
			"rejection and rollback are operator-signed actions with no tool.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"status": map[string]interface{}{"type": "string", "enum": []string{
					capability.StatusStaged, capability.StatusActive, capability.StatusSuperseded,
					capability.StatusRejected, capability.StatusRolledBack, capability.StatusFailed,
				}},
				"kind":  map[string]interface{}{"type": "string", "enum": capability.Kinds},
				"name":  map[string]interface{}{"type": "string"},
				"limit": map[string]interface{}{"type": "integer", "description": "Maximum revisions (default 100)."},
			},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		var f capability.ListFilter
		f.Status, _ = args["status"].(string)
		f.Kind, _ = args["kind"].(string)
		f.Name, _ = args["name"].(string)
		if n, ok := toInt64(args["limit"]); ok {
			f.Limit = int(n)
		}
		items, err := svc.List(ctx, f)
		if err != nil {
			return errResult(err.Error()), nil
		}
		return jsonResult(map[string]any{
			"revisions": items, "count": len(items),
			"active": svc.Registry().Snapshot(),
		}), nil
	})

	server.RegisterTool(toolapi.Tool{
		Name:             mcp.ToolGetCapabilityRevision,
		ShortDescription: "Read one capability revision with its diff, provenance and gate results.",
		Description:      "Returns one capability-layer revision by id: manifest, content hash, diff, provenance, gate results, status and decision.",
		InputSchema: map[string]interface{}{
			"type":     "object",
			"required": []string{"id"},
			"properties": map[string]interface{}{
				"id": map[string]interface{}{"type": "integer"},
			},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		id, ok := toInt64(args["id"])
		if !ok || id <= 0 {
			return errResult("id is required"), nil
		}
		rev, err := svc.Get(ctx, id)
		if err != nil {
			return errResult(err.Error()), nil
		}
		return jsonResult(rev), nil
	})
}

func capabilityContent(v any) (json.RawMessage, error) {
	switch c := v.(type) {
	case map[string]interface{}:
		raw, err := json.Marshal(c)
		if err != nil {
			return nil, err
		}
		return raw, nil
	case string:
		trimmed := []byte(c)
		var probe map[string]any
		if err := json.Unmarshal(trimmed, &probe); err != nil {
			return nil, fmt.Errorf("content must be a JSON object")
		}
		return trimmed, nil
	default:
		return nil, fmt.Errorf("content must be a JSON object")
	}
}
