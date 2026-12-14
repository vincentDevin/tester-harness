package builtin

import (
	"context"
	"errors"
	"fmt"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/mcp"
	"tester-harness/internal/retest"
	"tester-harness/internal/toolapi"
)

// retestOpener sets up retests (retest.Service).
type retestOpener interface {
	Open(ctx context.Context, baselineID int64, findingIDs []int64, requestedBy string) (pgdb.RetestRun, pgdb.RoEDocument, error)
}

// registerRetestTool registers retest_engagement. It needs no approval of its
// own: the retest runs only once an operator signs its Rules of Engagement.
func registerRetestTool(server *mcp.Server, retests retestOpener, bus events.Bus, logger *zap.Logger) {
	tool := toolapi.Tool{
		Name: mcp.ToolRetestEngagement,
		Description: "Set up a retest of an engagement's findings: a new engagement on the same target that re-runs each " +
			"finding's recorded confirming check and reports what it shows. A finding is reported fixed only when the target " +
			"answered and its check no longer held; a target that did not answer, a step that failed or was refused, and a " +
			"finding with no recorded check are reported as such, never as fixed. The retest is created planned, with Rules of " +
			"Engagement narrowed from the baseline's signed ones to the hosts and exploits the checks use; it runs once an " +
			"operator signs them. Exploit re-runs are held for operator approval as always.",
		ShortDescription: "Set up a retest of an engagement's findings",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"baseline_engagement_id": map[string]interface{}{"type": "integer", "description": "The engagement whose findings to re-check"},
				"finding_ids": map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "integer"},
					"description": "Only these findings; default every open, confirmed or remediated finding of the baseline"},
			},
			"required": []string{"baseline_engagement_id"},
		},
	}
	handler := func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		if retests == nil {
			return errResult("Retests need the database, which is not configured."), nil
		}
		baseline := optionalInt64(args["baseline_engagement_id"])
		if baseline == nil {
			return errResult("baseline_engagement_id must be the id of the engagement to retest."), nil
		}
		var ids []int64
		if raw, ok := args["finding_ids"].([]interface{}); ok {
			for _, v := range raw {
				id := optionalInt64(v)
				if id == nil {
					return errResult("finding_ids must be ids of the baseline's findings."), nil
				}
				ids = append(ids, *id)
			}
		}
		source, connID := sourceFromContext(ctx)
		requestedBy := "agent"
		if connID != "" {
			requestedBy += ":" + connID
		}
		run, draft, err := retests.Open(ctx, *baseline, ids, requestedBy)
		switch {
		case errors.Is(err, retest.ErrNoSignedBaseline), errors.Is(err, retest.ErrNotRetestable), errors.Is(err, retest.ErrNothingToRetest),
			errors.Is(err, pgdb.ErrRetestUnauthorized), errors.Is(err, pgdb.ErrNotFound):
			return errResult(fmt.Sprintf("No retest was set up: %v.", err)), nil
		case err != nil:
			logger.Warn("Could not set up a retest", zap.Int64("baseline_engagement_id", *baseline), zap.Error(err))
			return errResult(fmt.Sprintf("Could not set up the retest: %v", err)), nil
		}
		if bus != nil {
			ev := retest.Opened(run, draft)
			ev.Source, ev.ConnID, ev.ToolName = source, connID, mcp.ToolRetestEngagement
			bus.Publish(ev)
		}
		return jsonResult(map[string]any{
			"retest_run_id":        run.ID,
			"retest_engagement_id": run.RetestEngagementID,
			"roe_draft":            map[string]any{"id": draft.ID, "version": draft.Version},
			"finding_ids":          run.FindingIDs,
			"needs_secrets":        run.NeedsSecrets,
			"next":                 retest.Next(run),
		}), nil
	}
	server.RegisterTool(tool, handler)
}
