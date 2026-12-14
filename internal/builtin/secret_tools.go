package builtin

import (
	"context"
	"fmt"
	"strings"

	"go.uber.org/zap"

	"tester-harness/internal/execgate"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/secretvault"
	"tester-harness/internal/toolapi"
)

type secretDeps struct {
	server   *mcp.Server
	vault    *secretvault.Service
	approval execgate.OperatorApproval
	logger   *zap.Logger
}

// registerSecretVaultTools registers captured-secret capture/list/use tools.
// The secret value is encrypted before storage and never returned by a tool;
// use is gated by a signed RoE and an operator approval and executes one shell
// command with the value substituted only after the scope gate.
func registerSecretVaultTools(d secretDeps) {
	if d.server == nil {
		return
	}
	if d.logger == nil {
		d.logger = zap.NewNop()
	}
	captureTool := toolapi.Tool{
		Name:             mcp.ToolCaptureSecret,
		ShortDescription: "Capture a secret as encrypted typed evidence; only its metadata is ever shown.",
		Description: "Encrypt and record a secret captured during the engagement (password, token, API key, " +
			"private key, session cookie, connection string, other). Only AES-256-GCM ciphertext is stored; the " +
			"value is never returned, logged, published or written to evidence. Use `use_captured_secret` to use it " +
			"under a signed RoE and an operator approval. Close-out destroys the ciphertext and records it on the chain.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"kind":   map[string]interface{}{"type": "string", "enum": secretvault.Kinds, "description": "Secret kind (required)."},
				"label":  map[string]interface{}{"type": "string", "description": "Human-readable label (required)."},
				"secret": map[string]interface{}{"type": "string", "description": "The secret value (required; encrypted, never stored or returned in plaintext)."},
				"source": map[string]interface{}{"type": "string", "description": "Optional source note (tool/attempt that captured it)."},
			},
			"required": []string{"kind", "label", "secret"},
		},
	}
	d.server.RegisterTool(captureTool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		if d.vault == nil {
			return errResult("Captured secrets require Postgres and an instance key."), nil
		}
		engID, _, _ := sandbox.AttributionFromContext(ctx)
		if engID == 0 {
			return errResult("No active engagement. Call start_engagement first: a captured secret belongs to an engagement."), nil
		}
		sec, err := d.vault.Capture(ctx, secretvault.CaptureInput{
			EngagementID: engID,
			Kind:         stringArg(args["kind"]),
			Label:        stringArg(args["label"]),
			Value:        stringArg(args["secret"]),
			Source:       stringArg(args["source"]),
		})
		if err != nil {
			return errResult(fmt.Sprintf("Could not capture the secret: %v", err)), nil
		}
		return jsonResult(map[string]any{
			"id": sec.ID, "engagement_id": sec.EngagementID, "kind": sec.Kind, "label": sec.Label,
			"source": sec.Source, "status": sec.Status, "created_at": sec.CreatedAt,
			"message": "Captured and encrypted. The value is never returned; use use_captured_secret under a signed RoE and operator approval.",
		}), nil
	})

	listTool := toolapi.Tool{
		Name:             mcp.ToolListCapturedSecrets,
		ShortDescription: "List captured-secret metadata (never values) and destruction status.",
		Description: "List the engagement's captured secrets: kind, label, source, status (active or destroyed), " +
			"use count and timestamps. Secret values are never stored in the metadata or returned.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"kind":   map[string]interface{}{"type": "string", "enum": secretvault.Kinds, "description": "Optional kind filter."},
				"status": map[string]interface{}{"type": "string", "enum": []string{secretvault.StatusActive, secretvault.StatusDestroyed}, "description": "Optional status filter."},
			},
		},
	}
	d.server.RegisterTool(listTool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		if d.vault == nil {
			return errResult("Captured secrets require Postgres and an instance key."), nil
		}
		engID, _, _ := sandbox.AttributionFromContext(ctx)
		if engID == 0 {
			return errResult("No active engagement. Call start_engagement first."), nil
		}
		items, err := d.vault.ListForEngagement(ctx, engID)
		if err != nil {
			return errResult(err.Error()), nil
		}
		kind := strings.TrimSpace(stringArg(args["kind"]))
		status := strings.TrimSpace(stringArg(args["status"]))
		out := make([]secretvault.Secret, 0, len(items))
		for _, sec := range items {
			if kind != "" && sec.Kind != kind {
				continue
			}
			if status != "" && sec.Status != status {
				continue
			}
			out = append(out, sec)
		}
		return jsonResult(map[string]any{"items": out}), nil
	})

	useTool := toolapi.Tool{
		Name:             mcp.ToolUseCapturedSecret,
		ShortDescription: "Use a captured secret in one shell command under a signed RoE and operator approval.",
		Description: "Use one captured secret in a foreground shell command. The command must contain the " +
			secretvault.Placeholder + " placeholder; the harness substitutes the decrypted value only after the " +
			"scope gate, masks it out of the result and records a captured_secret_used event without the value. " +
			"Refused unless a signed Rules of Engagement are in force and the operator approves this use. The " +
			"command runs through the same exec gate and scope checks as any shell command; background commands " +
			"are not permitted.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"secret_id": map[string]interface{}{"type": "integer", "description": "Captured secret id from list_captured_secrets (required)."},
				"command":   map[string]interface{}{"type": "string", "description": "Foreground shell command containing " + secretvault.Placeholder + " (required)."},
			},
			"required": []string{"secret_id", "command"},
		},
	}
	d.server.RegisterTool(useTool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		if d.vault == nil {
			return errResult("Captured secrets require Postgres and an instance key."), nil
		}
		engID, _, _ := sandbox.AttributionFromContext(ctx)
		if engID == 0 {
			return errResult("No active engagement. Call start_engagement first."), nil
		}
		id, ok := toInt64(args["secret_id"])
		if !ok || id <= 0 {
			return errResult("secret_id must be a positive integer from list_captured_secrets."), nil
		}
		command := stringArg(args["command"])
		if !strings.Contains(command, secretvault.Placeholder) {
			return errResult(fmt.Sprintf("The command must contain the %s placeholder; the secret is never returned to you.", secretvault.Placeholder)), nil
		}
		if sandbox.RoEFromContext(ctx).RoEID == 0 {
			return errResult("REFUSED — captured-secret use requires signed Rules of Engagement in force. Propose and sign an RoE first."), nil
		}
		sec, err := d.vault.Describe(ctx, engID, id)
		if err != nil {
			return errResult(fmt.Sprintf("Captured secret is not available to this engagement: %v", err)), nil
		}
		held := d.approval.Hold(ctx, execgate.ApprovalAsk{
			EngagementID: engID, Tool: mcp.ToolUseCapturedSecret, Rule: secretvault.RuleUse,
			Args:   map[string]any{"secret_id": id, "kind": sec.Kind, "label": sec.Label, "command": command},
			Reason: fmt.Sprintf("use captured %s %q in a shell command", sec.Kind, sec.Label),
		})
		if !held.Approved() {
			return errResult(fmt.Sprintf("REFUSED — captured-secret use needs operator approval: %s. The refusal has been recorded.", held.Refusal())), nil
		}
		value, err := d.vault.Reveal(ctx, engID, id)
		if err != nil {
			return errResult(fmt.Sprintf("Could not decrypt the captured secret: %v", err)), nil
		}
		execCtx := execgate.WithSensitiveValue(ctx, secretvault.Placeholder, value)
		result, _, callErr := d.server.CallTool(execCtx, "exec", map[string]any{"command": command})
		if callErr != nil {
			return errResult(fmt.Sprintf("Captured-secret command could not run: %v", callErr)), nil
		}
		approvalID := held.Request.ID
		if merr := d.vault.MarkUsed(ctx, engID, id, &approvalID, mcp.ToolUseCapturedSecret); merr != nil {
			d.logger.Warn("Captured secret was used but its use event could not be recorded",
				zap.Int64("engagement_id", engID), zap.Int64("secret_id", id), zap.Error(merr))
		}
		// Defence in depth: outputs are already masked by the executor, but
		// never return the raw value from this handler.
		if result != nil {
			for i := range result.Content {
				result.Content[i].Text = strings.ReplaceAll(result.Content[i].Text, value, "[REDACTED]")
			}
		}
		return result, nil
	})
	d.logger.Info("Captured-secret tools registered",
		zap.Strings("tools", []string{mcp.ToolCaptureSecret, mcp.ToolListCapturedSecrets, mcp.ToolUseCapturedSecret}))
}
