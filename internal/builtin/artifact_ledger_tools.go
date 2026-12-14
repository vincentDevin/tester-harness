package builtin

import (
	"context"
	"fmt"
	"strings"

	"go.uber.org/zap"

	"tester-harness/internal/artifactledger"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"
)

// registerArtifactLedgerTools registers the created-artifact ledger tools:
// recording an artifact before creating it and listing the engagement's ledger.
func registerArtifactLedgerTools(server *mcp.Server, svc *artifactledger.Service, logger *zap.Logger) {
	if server == nil {
		return
	}
	if logger == nil {
		logger = zap.NewNop()
	}
	recordTool := toolapi.Tool{
		Name:             mcp.ToolRegisterCreatedArtifact,
		ShortDescription: "Record a created artifact (account, token, upload, VM, ...) with its teardown and verify commands.",
		Description: "Record an artifact you are about to create on a target or third party in the engagement's " +
			"created-artifact ledger, BEFORE creating it. Every created artifact must have a ledger entry: name its " +
			"kind (account, token, uploaded_file, vm, other), a label, the operator-declared sandbox box whose " +
			"runner removes it, and the teardown and verify shell commands. Teardown removes only this artifact; " +
			"verify must print nothing (or 0) once it is gone and something non-empty otherwise. At engagement " +
			"close-out the harness runs teardown and verify for every outstanding artifact and records the " +
			"verified result or flags it outstanding on the activity chain.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"kind":     map[string]interface{}{"type": "string", "enum": artifactledger.Kinds, "description": "Artifact kind (required)."},
				"label":    map[string]interface{}{"type": "string", "description": "Human-readable label (required)."},
				"box":      map[string]interface{}{"type": "string", "description": "Operator-declared sandbox box where teardown/verify run (required)."},
				"teardown": map[string]interface{}{"type": "string", "description": "Shell command that removes only this artifact (required)."},
				"verify":   map[string]interface{}{"type": "string", "description": "Shell command that prints nothing/0 when the artifact is gone (required except for beacon canaries)."},
				"target":   map[string]interface{}{"type": "string", "description": "Optional target host/service."},
				"locator":  map[string]interface{}{"type": "string", "description": "Optional identifier (username, token id, path, VM id)."},
			},
			"required": []string{"kind", "label", "box", "teardown", "verify"},
		},
	}
	server.RegisterTool(recordTool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		if svc == nil {
			return errResult("The created-artifact ledger requires Postgres."), nil
		}
		engID, _, _ := sandbox.AttributionFromContext(ctx)
		if engID == 0 {
			return errResult("No active engagement. Call start_engagement first: a created artifact belongs to an engagement."), nil
		}
		art, err := svc.Record(ctx, artifactledger.CreateInput{
			EngagementID: engID,
			Kind:         stringArg(args["kind"]),
			Label:        stringArg(args["label"]),
			Box:          stringArg(args["box"]),
			Target:       stringArg(args["target"]),
			Locator:      stringArg(args["locator"]),
			Teardown:     stringArg(args["teardown"]),
			Verify:       stringArg(args["verify"]),
		})
		if err != nil {
			return errResult(fmt.Sprintf("Could not record the created artifact: %v", err)), nil
		}
		logger.Info("Created artifact recorded",
			zap.Int64("engagement_id", engID), zap.Int64("artifact_id", art.ID),
			zap.String("kind", art.Kind), zap.String("box", art.Box))
		return jsonResult(map[string]any{
			"id": art.ID, "engagement_id": art.EngagementID, "kind": art.Kind, "label": art.Label,
			"box": art.Box, "target": art.Target, "locator": art.Locator, "status": art.Status,
			"created_at": art.CreatedAt,
			"message":    "Recorded. Engagement close-out will run teardown and verify and report it torn_down or outstanding.",
		}), nil
	})

	listTool := toolapi.Tool{
		Name:             mcp.ToolListCreatedArtifacts,
		ShortDescription: "List the engagement's created-artifact ledger with teardown status.",
		Description: "List every artifact recorded in the engagement's created-artifact ledger: kind, label, box, " +
			"target/locator, teardown/verify commands, status (outstanding or torn_down), note and timestamps. " +
			"Outstanding entries are torn down and verified at engagement close-out.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"kind":   map[string]interface{}{"type": "string", "enum": artifactledger.Kinds, "description": "Optional kind filter."},
				"status": map[string]interface{}{"type": "string", "enum": []string{artifactledger.StatusOutstanding, artifactledger.StatusTornDown}, "description": "Optional status filter."},
			},
		},
	}
	server.RegisterTool(listTool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		if svc == nil {
			return errResult("The created-artifact ledger requires Postgres."), nil
		}
		engID, _, _ := sandbox.AttributionFromContext(ctx)
		if engID == 0 {
			return errResult("No active engagement. Call start_engagement first."), nil
		}
		items, err := svc.ListForEngagement(ctx, engID)
		if err != nil {
			return errResult(err.Error()), nil
		}
		kindFilter := strings.TrimSpace(stringArg(args["kind"]))
		statusFilter := strings.TrimSpace(stringArg(args["status"]))
		out := make([]artifactledger.Artifact, 0, len(items))
		for _, a := range items {
			if kindFilter != "" && a.Kind != kindFilter {
				continue
			}
			if statusFilter != "" && a.Status != statusFilter {
				continue
			}
			out = append(out, a)
		}
		return jsonResult(map[string]any{"items": out}), nil
	})
	logger.Info("Created-artifact ledger tools registered",
		zap.Strings("tools", []string{mcp.ToolRegisterCreatedArtifact, mcp.ToolListCreatedArtifacts}))
}
