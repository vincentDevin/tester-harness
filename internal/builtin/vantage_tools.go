package builtin

import (
	"context"
	"fmt"
	"strings"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"
	"tester-harness/internal/vantage"

	"go.uber.org/zap"
)

// registerVantageArtifactTools registers the captured-material ledger tools:
// an agent can record a credential, session or capability URL it obtained
// (only its digest is stored, bound to the current vantage) and list the
// engagement's captured metadata (never a value). Reuse from another vantage
// is refused by the gate unless an operator approves it.
func registerVantageArtifactTools(server *mcp.Server, store *pgdb.VantageArtifacts, logger *zap.Logger) {
	if server == nil {
		return
	}
	if logger == nil {
		logger = zap.NewNop()
	}
	recordTool := toolapi.Tool{
		Name:             mcp.ToolRecordVantageArtifact,
		ShortDescription: "Record a captured credential, session or capability URL bound to its current vantage.",
		Description: "Bind a captured credential, session token or capability URL to the vantage (sandbox zone or " +
			"connection) where it was obtained. Only a SHA-256 digest is stored — the value itself is never kept, " +
			"logged or shown. By default a captured artifact cannot be replayed from another vantage; cross-vantage " +
			"reuse is held for operator approval and recorded on the hash-chained activity log. Pass the value in " +
			"`secret`; it is redacted from the persisted tool-execution arguments.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"kind":   map[string]interface{}{"type": "string", "enum": vantage.Kinds, "description": "Artifact kind (required)."},
				"secret": map[string]interface{}{"type": "string", "description": "The captured credential/session/capability URL value (required; hashed, never stored)."},
				"label":  map[string]interface{}{"type": "string", "description": "Optional human-readable label shown in the ledger."},
				"source": map[string]interface{}{"type": "string", "description": "Optional source note (e.g. the tool/attempt that captured it)."},
			},
			"required": []string{"kind", "secret"},
		},
	}
	server.RegisterTool(recordTool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		if store == nil {
			return errResult("Vantage artifact recording requires Postgres."), nil
		}
		engID, _, _ := sandbox.AttributionFromContext(ctx)
		if engID == 0 {
			return errResult("No active engagement. Call start_engagement first: a captured artifact belongs to an engagement and its vantage."), nil
		}
		kind := strings.TrimSpace(stringArg(args["kind"]))
		secret := stringArg(args["secret"])
		label := stringArg(args["label"])
		source := stringArg(args["source"])
		art, err := store.Record(ctx, vantage.RecordInput{
			EngagementID: engID, Kind: kind, Label: label, Value: secret,
			Vantage: sandbox.VantageFromContext(ctx), Source: source,
		})
		if err != nil {
			return errResult(fmt.Sprintf("Could not record the captured artifact: %v", err)), nil
		}
		logger.Info("Captured vantage artifact recorded",
			zap.Int64("engagement_id", engID), zap.Int64("artifact_id", art.ID),
			zap.String("kind", art.Kind), zap.String("vantage", art.Vantage))
		return jsonResult(map[string]any{
			"id": art.ID, "engagement_id": art.EngagementID, "kind": art.Kind, "label": art.Label,
			"digest": art.Digest, "vantage": art.Vantage, "source": art.Source, "created_at": art.CreatedAt,
			"message": "Recorded. Only the digest is stored; reuse from another vantage needs operator approval.",
		}), nil
	})

	listTool := toolapi.Tool{
		Name:             mcp.ToolListVantageArtifacts,
		ShortDescription: "List the engagement's captured credentials/sessions/capability URLs and their vantage binding.",
		Description: "List the engagement's captured artifact metadata: kind, label, digest, the vantage it is bound " +
			"to, creation and last-used time. Secret values are never stored and never returned.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"kind":  map[string]interface{}{"type": "string", "enum": vantage.Kinds, "description": "Optional kind filter."},
				"limit": map[string]interface{}{"type": "integer", "description": "Maximum rows (default 200, max 500)."},
			},
		},
	}
	server.RegisterTool(listTool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		if store == nil {
			return errResult("Vantage artifacts require Postgres."), nil
		}
		engID, _, _ := sandbox.AttributionFromContext(ctx)
		if engID == 0 {
			return errResult("No active engagement. Call start_engagement first."), nil
		}
		kind := strings.TrimSpace(stringArg(args["kind"]))
		limit := 200
		if n, ok := toInt64(args["limit"]); ok && n > 0 {
			limit = int(n)
		}
		items, err := store.ListForEngagement(ctx, engID, kind, limit)
		if err != nil {
			return errResult(err.Error()), nil
		}
		if items == nil {
			items = []vantage.Artifact{}
		}
		return jsonResult(map[string]any{"items": items}), nil
	})
	logger.Info("Vantage artifact tools registered",
		zap.Strings("tools", []string{mcp.ToolRecordVantageArtifact, mcp.ToolListVantageArtifacts}))
}
