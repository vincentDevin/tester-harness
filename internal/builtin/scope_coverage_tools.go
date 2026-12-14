package builtin

import (
	"context"
	"fmt"
	"strings"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"

	"go.uber.org/zap"
)

func registerScopeCoverageTool(mcpServer *mcp.Server, engagements *pgdb.Engagements, logger *zap.Logger) {
	tool := toolapi.Tool{
		Name:             mcp.ToolRecordScopeCoverage,
		ShortDescription: "Record that a test was run, deliberately skipped, or excluded from scope.",
		Description: "Record coverage for one methodology test, tool, or check against the active engagement. " +
			"Use state=run when you executed it, state=not_run when it was in scope but you did NOT execute it, " +
			"and state=out_of_scope when it was excluded up front. A reason is REQUIRED for not_run and " +
			"out_of_scope — the report distinguishes 'tested, found nothing' from 'never tested', and an " +
			"unexplained gap is indistinguishable from an oversight. Recording the same test again overwrites " +
			"the earlier entry, so a test that starts as not_run and later executes can be updated to run.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"test_id": map[string]interface{}{
					"type":        "string",
					"description": "Identifier for the test: a methodology id like WSTG-ATHN-01, a tool name, or a check id (required).",
				},
				"state": map[string]interface{}{
					"type":        "string",
					"enum":        []string{"run", "not_run", "out_of_scope"},
					"description": "run | not_run | out_of_scope (required).",
				},
				"reason": map[string]interface{}{
					"type":        "string",
					"description": "Why it was not run, or why it is out of scope. REQUIRED unless state=run.",
				},
			},
			"required": []string{"test_id", "state"},
		},
	}

	mcpServer.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		errResult := func(msg string) *toolapi.ToolResult {
			return &toolapi.ToolResult{
				Content: []toolapi.Content{{Type: "text", Text: msg}},
				IsError: true,
			}
		}
		if engagements == nil {
			return errResult("Scope coverage requires Postgres to be configured."), nil
		}

		engID, _, _ := sandbox.AttributionFromContext(ctx)
		if engID == 0 {
			return errResult("No active engagement. Call start_engagement first — coverage is recorded against an engagement."), nil
		}

		testID, _ := args["test_id"].(string)
		state, _ := args["state"].(string)
		reason, _ := args["reason"].(string)

		if err := engagements.RecordScopeCoverage(ctx, pgdb.ScopeCoverage{
			EngagementID: engID,
			TestID:       strings.TrimSpace(testID),
			State:        strings.TrimSpace(state),
			Reason:       reason,
		}); err != nil {
			return errResult(fmt.Sprintf("Failed to record scope coverage: %v", err)), nil
		}

		logger.Info("Scope coverage recorded",
			zap.Int64("engagement_id", engID), zap.String("test_id", testID), zap.String("state", state))

		summary, err := engagements.ScopeCoverageSummary(ctx, engID)
		if err != nil {

			return &toolapi.ToolResult{
				Content: []toolapi.Content{{Type: "text", Text: fmt.Sprintf("Recorded %s as %s.", testID, state)}},
			}, nil
		}

		return &toolapi.ToolResult{
			Content: []toolapi.Content{{Type: "text", Text: fmt.Sprintf(
				"Recorded %s as %s for engagement #%d.\n\nCoverage so far: %d run, %d in-scope but not executed, %d out of scope.\nThese appear in the report's Scope section, including the reasons.",
				testID, state, engID, summary["run"], summary["not_run"], summary["out_of_scope"])}},
		}, nil
	})

	logger.Info("Scope coverage tool registered successfully")
}
