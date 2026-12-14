package builtin

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/discovery"
	"tester-harness/internal/execgate"
	"tester-harness/internal/mcp"
	"tester-harness/internal/scheduler"
	"tester-harness/internal/toolapi"

	"go.uber.org/zap"
)

type autonomyDeps struct {
	server    *mcp.Server
	jobs      *pgdb.ScheduledJobs
	runs      *pgdb.JobRuns
	scheduler *scheduler.Scheduler
	sweeper   *discovery.Sweeper
	// approval holds agent-created, run-now and re-enabled jobs for an operator.
	approval execgate.OperatorApproval
	logger   *zap.Logger
}

const dbBudget = 10 * time.Second

func registerAutonomyTools(d autonomyDeps) {
	if d.logger == nil {
		d.logger = zap.NewNop()
	}

	registerScheduleCreate(d)
	registerScheduleList(d)
	registerScheduleDelete(d)
	registerScheduleRunNow(d)
	registerScheduleSetEnabled(d)
	registerDiscoverySweep(d)
	registerJobRuns(d)

	d.logger.Info("Autonomy control tools registered",
		zap.Strings("tools", []string{
			mcp.ToolScheduleCreate,
			mcp.ToolScheduleList,
			mcp.ToolScheduleDelete,
			mcp.ToolScheduleRunNow,
			mcp.ToolScheduleSetEnabled,
			mcp.ToolDiscoverySweep,
			mcp.ToolJobRuns,
		}),
		zap.Bool("postgres_available", d.jobs != nil),
		zap.Bool("scheduler_available", d.scheduler != nil),
		zap.Bool("sweeper_available", d.sweeper != nil),
	)
}

func registerScheduleCreate(d autonomyDeps) {
	tool := toolapi.Tool{
		Name:             mcp.ToolScheduleCreate,
		ShortDescription: "Create a durable scheduled autonomy job and add it to the live scheduler.",
		Description: "Persist a scheduled_jobs row and register it on the running cron set. " +
			"A job is one of three deterministic kinds (no LLM): " +
			"'discovery' runs a scope-gated sweep profile; 'playbook' runs a fixed, ordered list of tool calls; " +
			"'trigger' POSTs a JSON envelope to an external URL so your own harness becomes the scheduled brain. " +
			"The job belongs to this session's engagement, runs under its scope only while it is active, and is held for " +
			"operator approval before it is created (state the purpose in `reason`). " +
			"The job is created enabled. In a short-lived stdio session the scheduler is not running, so the row is " +
			"persisted and will load when the long-lived HTTP server next starts.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"name":          map[string]interface{}{"type": "string", "description": "Human-readable job label (required)."},
				"engagement_id": map[string]interface{}{"type": "integer", "description": "Optional; must equal this session's engagement, which the job always belongs to."},
				"reason":        map[string]interface{}{"type": "string", "description": "Why this job is needed; shown to the approving operator."},
				"kind":          map[string]interface{}{"type": "string", "description": "Job kind (required).", "enum": pgdb.ValidJobKinds},
				"cron":          map[string]interface{}{"type": "string", "description": "Cron expression, robfig/cron syntax, e.g. '@every 1h' or '0 */6 * * *' (required)."},
				"spec":          map[string]interface{}{"type": "string", "description": "Kind-specific config as a JSON STRING. discovery: {\"profile\":\"quick|full|web\"}; playbook: {\"steps\":[{\"tool\":\"nmap\",\"args\":{...}}],\"continue_on_error\":false}; trigger: {\"url\":\"https://...\",\"headers\":{...}}; validation: {\"techniques\":[\"linux-cron-beacon\"],\"boxes\":[\"web-01\"],\"listener\":\"https://...\",\"settle_seconds\":180,\"source\":\"wazuh\",\"ttl_minutes\":30,\"timeout_minutes\":60} (deploy, wait, adjudicate and tear down each pair; read results with validation_runs)."},
			},
			"required": []string{"name", "kind", "cron"},
		},
	}
	d.server.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		if d.jobs == nil {
			return errResult("Autonomy tools require Postgres. Set DATABASE_DSN or run via docker compose."), nil
		}
		name := strings.TrimSpace(stringArg(args["name"]))
		kind := strings.TrimSpace(stringArg(args["kind"]))
		cronExpr := strings.TrimSpace(stringArg(args["cron"]))

		spec, specErr := specFromArg(args["spec"])
		if specErr != nil {
			return errResult(specErr.Error()), nil
		}

		// A job belongs to the session's engagement: it runs under that scope and
		// only while the engagement is active.
		engID := resolveEngagementID(ctx)
		if engID <= 0 {
			return errResult("Scheduled jobs belong to an engagement: call start_engagement first. " + jobOperatorPath), nil
		}
		if raw, ok := args["engagement_id"]; ok && raw != nil {
			if id, ok2 := toInt64(raw); !ok2 || id != engID {
				return errResult(fmt.Sprintf("engagement_id must be this session's engagement (%d).", engID)), nil
			}
		}
		if name == "" || cronExpr == "" || !validJobKind(kind) {
			return errResult(fmt.Sprintf("name, cron and a kind of %s are required.", strings.Join(pgdb.ValidJobKinds, " | "))), nil
		}
		if ok, why := d.approval.Request(ctx, engID, mcp.ToolScheduleCreate, execgate.RuleScheduledJob,
			jobApprovalArgs("create", 0, name, kind, cronExpr, spec, args["reason"]),
			fmt.Sprintf("agent requests a scheduled %s job %q (%s) for engagement %d%s", kind, name, cronExpr, engID, jobEffect(kind, spec))); !ok {
			return errResult("Scheduled job not created: " + why + ". " + jobOperatorPath), nil
		}

		cctx, cancel := context.WithTimeout(ctx, dbBudget)
		defer cancel()
		job, err := d.jobs.Create(cctx, pgdb.ScheduledJob{
			Name:         name,
			EngagementID: &engID,
			Kind:         kind,
			Spec:         spec,
			Cron:         cronExpr,
			Enabled:      true,
		})
		if err != nil {
			return errResult(fmt.Sprintf("Failed to create scheduled job: %v", err)), nil
		}

		scheduleWarning := addToLiveSchedule(d, job)

		out := map[string]interface{}{"job": job}
		if scheduleWarning != "" {
			out["schedule_warning"] = scheduleWarning
		}
		return jsonResult(out), nil
	})
}

func registerScheduleList(d autonomyDeps) {
	tool := toolapi.Tool{
		Name:             mcp.ToolScheduleList,
		ShortDescription: "List scheduled autonomy jobs, newest first.",
		Description:      "Return the durable scheduled_jobs definitions. Pass engagement_id to list only that engagement's jobs.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"engagement_id": map[string]interface{}{"type": "integer", "description": "Optional: only jobs bound to this engagement."},
			},
		},
	}
	d.server.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		if d.jobs == nil {
			return errResult("Autonomy tools require Postgres."), nil
		}
		var engFilter *int64
		if raw, ok := args["engagement_id"]; ok && raw != nil {
			if id, ok2 := toInt64(raw); ok2 && id > 0 {
				engFilter = &id
			}
		}

		cctx, cancel := context.WithTimeout(ctx, dbBudget)
		defer cancel()
		rows, err := d.jobs.List(cctx, false)
		if err != nil {
			return errResult(err.Error()), nil
		}
		out := make([]pgdb.ScheduledJob, 0, len(rows))
		for _, j := range rows {
			if engFilter != nil {
				if j.EngagementID == nil || *j.EngagementID != *engFilter {
					continue
				}
			}
			out = append(out, j)
		}
		return jsonResult(map[string]interface{}{"count": len(out), "jobs": out}), nil
	})
}

func registerScheduleDelete(d autonomyDeps) {
	tool := toolapi.Tool{
		Name:             mcp.ToolScheduleDelete,
		ShortDescription: "Delete a scheduled autonomy job and drop it from the live scheduler.",
		Description:      "Permanently remove a scheduled_jobs row and unregister it from the running cron set. Past job_runs are retained.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"id": map[string]interface{}{"type": "integer", "description": "Scheduled job id (required)."},
			},
			"required": []string{"id"},
		},
	}
	d.server.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		if d.jobs == nil {
			return errResult("Autonomy tools require Postgres."), nil
		}
		id, ok := toInt64(args["id"])
		if !ok {
			return errResult("Missing or invalid `id`."), nil
		}
		cctx, cancel := context.WithTimeout(ctx, dbBudget)
		defer cancel()
		if err := d.jobs.Delete(cctx, id); err != nil {
			return errResult(err.Error()), nil
		}
		if d.scheduler != nil {
			d.scheduler.Remove(id)
		}
		return jsonResult(map[string]interface{}{
			"id":      id,
			"deleted": true,
			"message": fmt.Sprintf("Deleted scheduled job %d and removed it from the live schedule.", id),
		}), nil
	})
}

func registerScheduleRunNow(d autonomyDeps) {
	tool := toolapi.Tool{
		Name:             mcp.ToolScheduleRunNow,
		ShortDescription: "Run a scheduled job immediately, out of band from its cron schedule.",
		Description: "Fire a scheduled job now, synchronously, recording a job_runs row exactly as a scheduled firing would. " +
			"Use this to test a job or to force a sweep/playbook/trigger without waiting for its cron time. " +
			"This can be long-running (it drives real recon tools).",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"id":     map[string]interface{}{"type": "integer", "description": "Scheduled job id (required)."},
				"reason": map[string]interface{}{"type": "string", "description": "Why; shown to the approving operator (run now / enable need approval)."},
			},
			"required": []string{"id"},
		},
	}
	d.server.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		if d.scheduler == nil {
			return errResult("schedule_run_now requires the scheduler (Postgres must be configured)."), nil
		}
		id, ok := toInt64(args["id"])
		if !ok {
			return errResult("Missing or invalid `id`."), nil
		}

		if blocked := d.approveJobAction(ctx, id, mcp.ToolScheduleRunNow, "run now", args["reason"]); blocked != nil {
			return blocked, nil
		}

		job, err := d.scheduler.RunNow(ctx, id)
		if err != nil {
			return errResult(fmt.Sprintf("Failed to run job %d: %v", id, err)), nil
		}

		out := map[string]interface{}{"job": job, "ran": true}

		if d.runs != nil {
			rctx, cancel := context.WithTimeout(ctx, dbBudget)
			defer cancel()
			if recent, rerr := d.runs.ListByJob(rctx, id); rerr == nil && len(recent) > 0 {
				out["run"] = recent[0]
			}
		}
		return jsonResult(out), nil
	})
}

func registerScheduleSetEnabled(d autonomyDeps) {
	tool := toolapi.Tool{
		Name:             mcp.ToolScheduleSetEnabled,
		ShortDescription: "Enable or disable a scheduled autonomy job and reconcile the live scheduler.",
		Description:      "Flip a job's enabled flag. Enabling adds it to the running cron set; disabling removes it. The job definition is kept either way.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"id":      map[string]interface{}{"type": "integer", "description": "Scheduled job id (required)."},
				"reason":  map[string]interface{}{"type": "string", "description": "Why; shown to the approving operator (run now / enable need approval)."},
				"enabled": map[string]interface{}{"type": "boolean", "description": "true to enable (schedule it), false to disable (unschedule it) (required)."},
			},
			"required": []string{"id", "enabled"},
		},
	}
	d.server.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		if d.jobs == nil {
			return errResult("Autonomy tools require Postgres."), nil
		}
		id, ok := toInt64(args["id"])
		if !ok {
			return errResult("Missing or invalid `id`."), nil
		}
		if _, present := args["enabled"]; !present {
			return errResult("Missing required `enabled` (boolean)."), nil
		}
		enabled := boolArg(args["enabled"])
		if enabled {
			if blocked := d.approveJobAction(ctx, id, mcp.ToolScheduleSetEnabled, "enable", args["reason"]); blocked != nil {
				return blocked, nil
			}
		}

		cctx, cancel := context.WithTimeout(ctx, dbBudget)
		defer cancel()
		if err := d.jobs.SetEnabled(cctx, id, enabled); err != nil {
			return errResult(err.Error()), nil
		}

		scheduleWarning := ""
		if d.scheduler != nil {
			if enabled {
				job, err := d.jobs.Get(cctx, id)
				if err != nil {
					scheduleWarning = "enabled in store, but could not reload job to schedule it: " + err.Error()
				} else {
					scheduleWarning = addToLiveSchedule(d, job)
				}
			} else {
				d.scheduler.Remove(id)
			}
		}

		out := map[string]interface{}{
			"id":      id,
			"enabled": enabled,
			"message": fmt.Sprintf("Scheduled job %d is now enabled=%t.", id, enabled),
		}
		if scheduleWarning != "" {
			out["schedule_warning"] = scheduleWarning
		}
		return jsonResult(out), nil
	})
}

func registerDiscoverySweep(d autonomyDeps) {
	tool := toolapi.Tool{
		Name:             mcp.ToolDiscoverySweep,
		ShortDescription: "Run a scope-gated discovery sweep now and return the result.",
		Description: "Run a deterministic discovery profile against an engagement's in-scope targets immediately. " +
			"Steps invoke the registered recon tools through the MCP executor, so the engagement's scope, ACL, approval " +
			"and recording all apply; out-of-scope targets are skipped, never scanned. Profiles: 'quick' (ping sweep + " +
			"top-1000 port scan), 'full' (broader ports + DNS/WHOIS), 'web' (web ports + shallow crawl). This can be long-running.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"engagement_id": map[string]interface{}{"type": "integer", "description": "Engagement to sweep; its scope JSON gates every target (required)."},
				"profile":       map[string]interface{}{"type": "string", "description": "Discovery profile: quick|full|web. Defaults to quick."},
			},
			"required": []string{"engagement_id"},
		},
	}
	d.server.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		if d.sweeper == nil {
			return errResult("discovery_sweep requires the discovery sweeper (Postgres must be configured)."), nil
		}
		engID, ok := toInt64(args["engagement_id"])
		if !ok || engID <= 0 {
			return errResult("Missing or invalid `engagement_id`."), nil
		}
		profile := strings.TrimSpace(stringArg(args["profile"]))
		if profile == "" {
			profile = "quick"
		}

		res, err := d.sweeper.Sweep(ctx, engID, profile)
		if err != nil {
			return errResult(fmt.Sprintf("Discovery sweep failed: %v", err)), nil
		}
		return jsonResult(res), nil
	})
}

func registerJobRuns(d autonomyDeps) {
	tool := toolapi.Tool{
		Name:             mcp.ToolJobRuns,
		ShortDescription: "List recent autonomy job-run history (the report-back view).",
		Description: "Return job_runs rows, newest first — each firing's status (ok/error/partial/running), one-line summary " +
			"and structured output. Pass job_id for one job's history, or engagement_id for all of an engagement's runs. " +
			"Exactly one of the two is required.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"job_id":        map[string]interface{}{"type": "integer", "description": "List runs of this scheduled job."},
				"engagement_id": map[string]interface{}{"type": "integer", "description": "List runs across this engagement."},
			},
		},
	}
	d.server.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		if d.runs == nil {
			return errResult("Autonomy tools require Postgres."), nil
		}
		jobID, hasJob := toInt64(args["job_id"])
		engID, hasEng := toInt64(args["engagement_id"])
		if hasJob && jobID <= 0 {
			hasJob = false
		}
		if hasEng && engID <= 0 {
			hasEng = false
		}
		if !hasJob && !hasEng {
			return errResult("Provide either `job_id` or `engagement_id`."), nil
		}

		cctx, cancel := context.WithTimeout(ctx, dbBudget)
		defer cancel()

		var (
			runs []pgdb.JobRun
			err  error
		)
		if hasJob {
			runs, err = d.runs.ListByJob(cctx, jobID)
		} else {
			runs, err = d.runs.ListByEngagement(cctx, engID)
		}
		if err != nil {
			return errResult(err.Error()), nil
		}
		return jsonResult(map[string]interface{}{"count": len(runs), "runs": runs}), nil
	})
}

func specFromArg(raw any) (json.RawMessage, error) {
	s := strings.TrimSpace(stringArg(raw))
	if s == "" {
		return nil, nil
	}
	if !json.Valid([]byte(s)) {
		return nil, fmt.Errorf("spec must be a valid JSON string, e.g. {\"profile\":\"quick\"}")
	}
	return json.RawMessage(s), nil
}

func addToLiveSchedule(d autonomyDeps, job pgdb.ScheduledJob) string {
	if d.scheduler == nil || !job.Enabled {
		return ""
	}
	if err := d.scheduler.Add(job); err != nil {
		d.logger.Info("autonomy: job persisted but not added to live schedule",
			zap.Int64("job_id", job.ID), zap.Error(err))
		return "job persisted but not added to the live schedule (" + err.Error() +
			"); it will be scheduled when the server next starts"
	}
	return ""
}

const jobOperatorPath = "Operators manage scheduled jobs from the dashboard (Jobs)."

func validJobKind(kind string) bool {
	for _, k := range pgdb.ValidJobKinds {
		if k == kind {
			return true
		}
	}
	return false
}

// approveJobAction holds running or re-enabling an existing job for an
// operator, attributed to the job's own engagement. A nil result means approved.
func (d autonomyDeps) approveJobAction(ctx context.Context, id int64, tool, action string, reason any) *toolapi.ToolResult {
	if d.jobs == nil {
		return errResult("Autonomy tools require Postgres.")
	}
	cctx, cancel := context.WithTimeout(ctx, dbBudget)
	job, err := d.jobs.Get(cctx, id)
	cancel()
	if err != nil {
		return errResult(fmt.Sprintf("Scheduled job %d not found.", id))
	}
	if job.EngagementID == nil {
		return errResult(fmt.Sprintf("Scheduled job %d has no engagement; jobs only run under an active engagement. Recreate it from an engagement session.", id))
	}
	ok, why := d.approval.Request(ctx, *job.EngagementID, tool, execgate.RuleScheduledJob,
		jobApprovalArgs(action, job.ID, job.Name, job.Kind, job.Cron, job.Spec, reason),
		fmt.Sprintf("agent requests to %s scheduled %s job %d %q (%s)%s", action, job.Kind, job.ID, job.Name, job.Cron, jobEffect(job.Kind, job.Spec)))
	if !ok {
		return errResult(fmt.Sprintf("Scheduled job %d not changed: %s. %s", id, why, jobOperatorPath))
	}
	return nil
}

// jobApprovalArgs is what the operator reviews. Trigger header values are
// withheld (they may carry credentials); their names are shown.
func jobApprovalArgs(action string, id int64, name, kind, cron string, spec json.RawMessage, reason any) map[string]any {
	out := map[string]any{"action": action, "name": name, "kind": kind, "cron": cron, "agent_reason": stringArg(reason)}
	if id > 0 {
		out["job_id"] = id
	}
	var m map[string]any
	if json.Unmarshal(spec, &m) == nil {
		if h, ok := m["headers"].(map[string]any); ok {
			names := make([]string, 0, len(h))
			for k := range h {
				names = append(names, k)
			}
			sort.Strings(names)
			m["headers"] = names
		}
		out["spec"] = m
	}
	return out
}

// jobEffect summarises what a job does, for the approval reason.
func jobEffect(kind string, spec json.RawMessage) string {
	var m map[string]any
	_ = json.Unmarshal(spec, &m)
	switch kind {
	case pgdb.JobKindTrigger:
		return fmt.Sprintf(": POSTs from the harness to %v", m["url"])
	case pgdb.JobKindPlaybook:
		var tools []string
		if steps, ok := m["steps"].([]any); ok {
			for _, st := range steps {
				if sm, ok := st.(map[string]any); ok {
					tools = append(tools, fmt.Sprint(sm["tool"]))
				}
			}
		}
		return ": runs " + strings.Join(tools, ", ")
	case pgdb.JobKindDiscovery:
		return fmt.Sprintf(": discovery sweep (profile %v)", m["profile"])
	}
	return ""
}
