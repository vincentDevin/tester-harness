package builtin

import (
	"context"
	"errors"
	"fmt"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/mcp"
	"tester-harness/internal/priority"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"

	"go.uber.org/zap"
)

type priorityDeps struct {
	server      *mcp.Server
	engagements *pgdb.Engagements
	priority    *pgdb.FindingPriority
	logger      *zap.Logger
}

func registerPriorityTools(d priorityDeps) {
	if d.server == nil {
		return
	}

	findingTool := toolapi.Tool{
		Name:             mcp.ToolPrioritizeFinding,
		ShortDescription: "Show a finding's action priority (Act / Attend / Track) and why.",
		Description: "Return the stored priority decision for one finding: its outcome " +
			"(act, attend or track), the four SSVC-style inputs it was decided from, the " +
			"table rule that fired, the policy version and a one-line rationale, with the " +
			"finding's triage status, owner, due date and whether a retest verified a fix. This " +
			"is the decision already recorded for the finding, not a fresh computation — it " +
			"cannot be used to probe what inputs would raise the outcome.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"finding_id": map[string]interface{}{"type": "integer", "description": "Finding (vulnerability) ID (required)."},
			},
			"required": []string{"finding_id"},
		},
	}
	d.server.RegisterTool(findingTool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		if d.priority == nil || d.engagements == nil {
			return errResult("Priority tools require Postgres."), nil
		}
		id, ok := toInt64(args["finding_id"])
		if !ok {
			return errResult("Missing or invalid `finding_id`."), nil
		}
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()

		f, err := d.engagements.GetFinding(ctx, id)
		if errors.Is(err, pgdb.ErrNotFound) {
			return errResult(fmt.Sprintf("Finding %d not found.", id)), nil
		}
		if err != nil {
			d.logger.Warn("prioritize_finding: read finding failed", zap.Int64("finding_id", id), zap.Error(err))
			return errResult("The findings store failed; try again."), nil
		}
		if engID, _, _ := sandbox.AttributionFromContext(ctx); engID != 0 && f.EngagementID != engID {
			return errResult(fmt.Sprintf("Finding %d is not in this engagement.", id)), nil
		}

		rec, err := d.priority.LatestFor(ctx, id)
		if errors.Is(err, pgdb.ErrNotFound) {
			return jsonResult(withTriage(map[string]any{
				"finding_id": id,
				"title":      f.Title,
				"priority":   nil,
				"message":    "No priority has been computed for this finding yet.",
			}, f)), nil
		}
		if err != nil {
			d.logger.Warn("prioritize_finding: read priority failed", zap.Int64("finding_id", id), zap.Error(err))
			return errResult("The priority store failed; try again."), nil
		}
		return jsonResult(findingPriorityMap(f, rec)), nil
	})

	engagementTool := toolapi.Tool{
		Name:             mcp.ToolPrioritizeEngagement,
		ShortDescription: "List an engagement's findings by action priority, worst first.",
		Description: "Return the stored priority decision for every open or confirmed finding " +
			"of an engagement, ordered Act then Attend then Track (and by severity within each), " +
			"with a count per outcome. Use it to decide what to remediate first. Each finding " +
			"carries its triage status, owner, due date and whether a retest verified a fix. " +
			"Findings with no computed priority are listed separately; findings fixed or set " +
			"aside are only counted. Pass engagement_id, or rely on the session's bound engagement.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"engagement_id": map[string]interface{}{"type": "integer", "description": "Engagement ID. Optional when the session is bound to one."},
			},
		},
	}
	d.server.RegisterTool(engagementTool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		if d.priority == nil || d.engagements == nil {
			return errResult("Priority tools require Postgres."), nil
		}
		engID, _ := toInt64(args["engagement_id"])
		if engID == 0 {
			engID, _, _ = sandbox.AttributionFromContext(ctx)
		}
		if engID == 0 {
			return errResult("prioritize_engagement needs an engagement: pass `engagement_id`, or start_engagement first."), nil
		}
		ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()

		q, err := d.priority.Queue(ctx, engID)
		if err != nil {
			d.logger.Warn("prioritize_engagement: read the queue failed", zap.Int64("engagement_id", engID), zap.Error(err))
			return errResult("The findings or priority store failed; try again."), nil
		}
		return jsonResult(q), nil
	})
}

// findingPriorityMap renders a finding and its stored priority decision for a
// tool result: the structured decision plus a one-line rationale.
func findingPriorityMap(f pgdb.Finding, rec pgdb.FindingPriorityRecord) map[string]any {
	policy := priority.Default().Exploitation()
	return withTriage(map[string]any{
		"finding_id":          f.ID,
		"title":               f.Title,
		"severity":            f.Severity,
		"outcome":             string(rec.Outcome),
		"input_tuple":         rec.Inputs,
		"matched_rule":        rec.MatchedRule,
		"policy_version":      rec.PolicyVersion,
		"computed_at":         rec.ComputedAt,
		"rationale":           rec.Decision().Explain(),
		"provenance":          rec.Provenance,
		"stale":               rec.Provenance.Stale(time.Now(), policy),
		"exploitation_policy": policy,
	}, f)
}

// withTriage adds a finding's triage state to a tool result: its status, who
// fixes it and by when, and whether a retest verified a fix.
func withTriage(m map[string]any, f pgdb.Finding) map[string]any {
	m["status"] = f.Status
	m["fix_verified"] = f.FixVerifiedAt != nil
	if f.Owner != "" {
		m["owner"] = f.Owner
	}
	if f.DueDate != nil {
		m["due_date"] = f.DueDate.Format(time.DateOnly)
	}
	return m
}
