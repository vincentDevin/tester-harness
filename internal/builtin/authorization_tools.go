package builtin

import (
	"context"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/mcp"
	"tester-harness/internal/toolapi"
)

// registerListAuthorizations exposes the recorded client authorizations to
// agents read-only. Recording and attaching stay operator actions.
func registerListAuthorizations(mcpServer *mcp.Server, authorizations *pgdb.Authorizations) {
	tool := toolapi.Tool{
		Name:             mcp.ToolListAuthorizations,
		ShortDescription: "List signed client authorizations and whether each is in force now.",
		Description: "Read-only list of the signed client authorizations an operator has recorded and attested, " +
			"newest first, with each one's client, validity window, scope summary, whether it is in force now, and its " +
			"assurance: signed (an operator signature, with its key) or attested (a typed name). " +
			"machine_checked says whether it carries a structured scope the harness enforces; without one, its scope " +
			"is only the summary and nothing checks the engagement's targets against it. " +
			"program is the bug-bounty program it was imported from, when it was: its in- and out-of-scope assets, " +
			"the vulnerability classes it excludes, the testing it prohibits, its rules and its severity rubric, and the " +
			"assets the harness cannot enforce. Keep to it: an excluded class is unlikely to be accepted. " +
			"Use it to find the authorization_id for start_engagement. You cannot record or attach an authorization: " +
			"if none in force covers the work, ask the operator and stop.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"in_force_only": map[string]interface{}{"type": "boolean", "description": "Only return authorizations in force now (default false)."},
				"limit":         map[string]interface{}{"type": "integer", "description": "Maximum records to scan, newest first (default 50, max 500)."},
			},
		},
	}
	mcpServer.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		if authorizations == nil {
			return errResult("Authorizations require Postgres."), nil
		}
		limit := 50
		if n, ok := toInt64(args["limit"]); ok && n > 0 {
			limit = int(min(n, 500))
		}
		inForceOnly, _ := args["in_force_only"].(bool)

		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		rows, err := authorizations.List(ctx, limit)
		if err != nil {
			return errResult(err.Error()), nil
		}
		now := time.Now()
		out := make([]map[string]interface{}, 0, len(rows))
		for _, a := range rows {
			inForce, why := a.CoversAt(now)
			if inForceOnly && !inForce {
				continue
			}
			out = append(out, map[string]interface{}{
				"id":                  a.ID,
				"title":               a.Title,
				"client_name":         a.ClientName,
				"valid_from":          a.ValidFrom,
				"valid_until":         a.ValidUntil,
				"scope_summary":       a.ScopeSummary,
				"attested_by":         a.AttestedBy,
				"attested_at":         a.AttestedAt,
				"assurance":           a.Assurance,
				"key_id":              a.KeyID,
				"document_sha256":     a.DocumentSHA256,
				"scope":               a.Scope,
				"machine_checked":     a.MachineChecked(),
				"program":             a.Program,
				"in_force":            inForce,
				"not_in_force_reason": why,
			})
		}
		return jsonResult(map[string]interface{}{"authorizations": out, "count": len(out)}), nil
	})
}
