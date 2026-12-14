package builtin

import (
	"context"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/scheduler"
	"tester-harness/internal/toolapi"

	"go.uber.org/zap"
)

const (
	defaultValidationRunsLimit = 10
	maxValidationRunsLimit     = 50
)

// registerValidationRunsTool exposes continuous-validation history: each
// validation job's recent runs, their results, and the drift of the latest
// run against the one before. Read-only.
func registerValidationRunsTool(server *mcp.Server, runs *pgdb.ValidationRuns, jobs *pgdb.ScheduledJobs, logger *zap.Logger) {
	if server == nil {
		return
	}
	if logger == nil {
		logger = zap.NewNop()
	}
	tool := toolapi.Tool{
		Name:             mcp.ToolValidationRuns,
		ShortDescription: "Continuous-validation runs, results and detection drift for a validation job or engagement.",
		Description: "Read the validation jobs' history: for one job (job_id) or every validation job of an engagement " +
			"(engagement_id, default the bound one), the latest runs newest first with each technique x box verdict " +
			"(detected, missed, unknown, error), and the drift of the latest finished run against the previous one: " +
			"regression (detected before, missed now), improvement, slower, new_baseline, not_assessable (the source " +
			"could not answer — never a regression) or unchanged. Read-only.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"job_id":        map[string]interface{}{"type": "integer", "description": "A validation job."},
				"engagement_id": map[string]interface{}{"type": "integer", "description": "Every validation job of this engagement; defaults to the bound one."},
				"limit":         map[string]interface{}{"type": "integer", "description": "Runs per job, newest first (default 10, max 50)."},
			},
		},
	}

	server.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		if runs == nil || jobs == nil {
			return errResult("Validation history requires Postgres."), nil
		}
		limit := defaultValidationRunsLimit
		if n, ok := toInt64(args["limit"]); ok && n > 0 {
			limit = int(min(n, maxValidationRunsLimit))
		}
		var selected []pgdb.ScheduledJob
		if id, ok := toInt64(args["job_id"]); ok {
			job, err := jobs.Get(ctx, id)
			if err != nil {
				return errResult(err.Error()), nil
			}
			if job.Kind != pgdb.JobKindValidation {
				return errResult("Job is not a validation job."), nil
			}
			selected = append(selected, job)
		} else {
			engID, ok := toInt64(args["engagement_id"])
			if !ok {
				engID, _, _ = sandbox.AttributionFromContext(ctx)
			}
			if engID <= 0 {
				return errResult("Pass `job_id` or `engagement_id`, or bind an engagement first."), nil
			}
			all, err := jobs.List(ctx, false)
			if err != nil {
				return errResult(err.Error()), nil
			}
			for _, j := range all {
				if j.Kind == pgdb.JobKindValidation && j.EngagementID != nil && *j.EngagementID == engID {
					selected = append(selected, j)
				}
			}
		}
		histories := make([]scheduler.ValidationHistory, 0, len(selected))
		for _, j := range selected {
			h, err := scheduler.LoadValidationHistory(ctx, runs, j.ID, limit)
			if err != nil {
				return errResult(err.Error()), nil
			}
			histories = append(histories, h)
		}
		logger.Debug("validation history read", zap.Int("jobs", len(histories)))
		return jsonResult(map[string]any{"jobs": histories}), nil
	})
}
