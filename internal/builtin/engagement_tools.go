package builtin

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"tester-harness/internal/artifactledger"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/execgate"
	"tester-harness/internal/mcp"
	"tester-harness/internal/opsecprofile"
	"tester-harness/internal/outcome/ledger"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"

	"go.uber.org/zap"
)

func registerEngagementTools(mcpServer *mcp.Server, sessions *pgdb.MCPSessions, pool *pgdb.Pool, bus events.Bus, roleToolsFor func(roleID string) []string, authorizations *pgdb.Authorizations, requireAuthorization, requireRoE bool, approval execgate.OperatorApproval, releaseSandbox func(context.Context, int64), logger *zap.Logger, closeout ...func(context.Context, int64) (artifactledger.Report, error)) {
	store := pgdb.NewEngagements(pool)
	targets := pgdb.NewTargets(pool)
	assetClasses := pgdb.NewAssetClasses(pool)
	roes := pgdb.NewRoEs(pool)
	jobs := pgdb.NewScheduledJobs(pool)

	if store != nil {
		store.SetTargets(pgdb.NewTargets(pool))
	}
	outcomes := ledger.New(pool, store)

	startTool := toolapi.Tool{
		Name:             mcp.ToolStartEngagement,
		ShortDescription: "Start a new engagement and become its active recipient for findings/objectives/tool-runs.",
		Description: "Create a new engagement with status=in_progress. Findings and " +
			"objectives created afterwards SHOULD set engagement_id to the returned id " +
			"so cross-engagement diffs work. Scope is a JSON object: " +
			`{"cidrs":["192.0.2.0/24"], "hostnames":["example.com"], "url_globs":["https://example.com/api/*"]}.` +
			" Tool execs whose target args fall outside this scope are rejected.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"name":           map[string]interface{}{"type": "string", "description": "Human-readable engagement label, e.g. 'honeypot-ctf-2026-05-08'."},
				"target":         map[string]interface{}{"type": "string", "description": "Canonical target hostname / URL / CIDR."},
				"target_version": map[string]interface{}{"type": "string", "description": "Optional build/SHA tag for regression diffs across runs."},
				"scope": map[string]interface{}{"type": "object", "description": "Rules of engagement, enforced server-side on every tool call." +
					"ALLOW list: {cidrs, hostnames, url_globs}. " +
					"Additional clauses, all optional: " +
					"deny:{cidrs,hostnames,url_globs} — explicitly excluded even when inside an allowed range, e.g. the domain controller inside an allowed /8; " +
					"forbidden_tools:[...] — tools never permitted in this engagement; " +
					"windows:[{days:[mon..sun],start:\"22:00\",end:\"06:00\",tz:\"UTC\"}] — permitted testing windows, end before start wraps midnight; " +
					"rate_limits:{per_minute:N,per_tool:{nmap:N}} — caps on how fast the engagement may act. " +
					"require_approval:{tools:[...],targets:{...},high_risk:true} — actions a human must sanction before they run; " +
					"dry_run:true — PLAN ONLY: work through the methodology and record what you WOULD run, without touching the target. " +
					"Transcribe these from the signed authorization rather than inventing them, and do not widen a scope to route around a denial: " +
					"a forbidden tool or a closed window is the client's decision, not a misconfiguration."},
				"role_id": map[string]interface{}{"type": "string", "description": "Optional role name driving this engagement (e.g. 'CTF', 'Penetration Testing')."},
				"notes":   map[string]interface{}{"type": "string", "description": "Optional free-form context / objective summary."},
				"opsec": map[string]interface{}{"type": "string", "enum": opsecprofile.Postures(), "description": "Optional opsec posture for this engagement (pacing + User-Agent normalization). " +
					"The effective posture for each call is the strictest of this, the engagement role's and the client role's; a global HARNESS_OPSEC supersedes all of them. " +
					"Change it later with set_engagement_opsec."},
				"authorization_id": map[string]interface{}{"type": "integer", "description": "Id of the signed client authorization covering this engagement. " +
					"An operator records and attests it in the dashboard; find the id with list_authorizations. Its validity window must include now. " +
					"Every engagement must cite a signed client authorization (enforced by the accountability floor). " +
					"Never invent an id: if you do not know which authorization covers this work, say so and stop rather than starting unauthorized."},
			},
			"required": []string{"name", "target"},
		},
	}
	mcpServer.RegisterTool(startTool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		if store == nil {
			return errResult("Engagement tools require Postgres. Set DATABASE_DSN or run via docker compose."), nil
		}
		name, _ := args["name"].(string)
		target, _ := args["target"].(string)
		version, _ := args["target_version"].(string)
		roleID, _ := args["role_id"].(string)
		notes, _ := args["notes"].(string)
		opsec, _ := args["opsec"].(string)
		if strings.TrimSpace(opsec) != "" {
			if _, ok := opsecprofile.PostureFor(opsec); !ok {
				return errResult(fmt.Sprintf("Unknown opsec posture %q. Use one of: %s.", opsec, strings.Join(opsecprofile.Postures(), ", "))), nil
			}
		}

		var scopeJSON json.RawMessage
		if v, ok := args["scope"].(map[string]interface{}); ok && len(v) > 0 {
			b, err := json.Marshal(v)
			if err != nil {
				return errResult(fmt.Sprintf("Invalid scope JSON: %v", err)), nil
			}
			scopeJSON = b
		}

		// A session is pinned to its first engagement's target. Opening an
		// engagement on a different target is held for operator approval.
		if conn := mcp.ConnectionFromContext(ctx); conn != nil {
			if pin, pinName, pinEng := conn.Pin(); pin != "" && !sameTarget(ctx, targets, target, pin) {
				ok, why := approval.Request(ctx, pinEng, mcp.ToolStartEngagement, execgate.RuleTargetSwitch, map[string]any{
					"from_target": pinName, "to_target": strings.TrimSpace(target), "name": name, "agent_reason": notes,
				}, fmt.Sprintf("a session pinned to target %q requests a new engagement %q on a different target %q", pinName, name, strings.TrimSpace(target)))
				if !ok {
					return errResult(fmt.Sprintf("Engagement not started: this session is pinned to target %q and switching targets needs operator approval (%s). "+
						"Start a new MCP session for another target.", pinName, why)), nil
				}
			}
		}

		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()

		var authorizationID *int64
		if raw, ok := args["authorization_id"]; ok {
			id, perr := coerceInt64(raw)
			if perr != nil || id <= 0 {
				return errResult("authorization_id must be a positive integer."), nil
			}
			if authorizations == nil {
				return errResult("This deployment cannot record authorizations (Postgres is not configured)."), nil
			}
			auth, aerr := authorizations.Get(ctx, id)
			if aerr != nil {
				return errResult(fmt.Sprintf("Authorization %d could not be loaded: %v", id, aerr)), nil
			}
			if ok, why := auth.CoversAt(time.Now()); !ok {
				return errResult(fmt.Sprintf(
					"Authorization %d does not cover this engagement: %s. Do not start unauthorized work.", id, why)), nil
			}
			if auth.MachineChecked() {
				var scope sandbox.Scope
				if len(scopeJSON) > 0 {
					if err := json.Unmarshal(scopeJSON, &scope); err != nil {
						return errResult(fmt.Sprintf("Engagement not started: its scope cannot be checked against authorization %d: %v", id, err)), nil
					}
				}
				if err := auth.Admits(scope, requireRoE); err != nil {
					return errResult(fmt.Sprintf("Engagement not started: %v. Copy the scope from the authorization "+
						"(list_authorizations returns it) and narrow it if needed; never widen it.", err)), nil
				}
			}
			authorizationID = &id
		} else if requireAuthorization {
			return errResult("This deployment requires every engagement to cite a signed client authorization " +
				"(enforced by the accountability floor). Find one in force with list_authorizations and pass its " +
				"authorization_id. If none covers this work, ask the operator to record it in the dashboard; " +
				"do not proceed without one."), nil
		}

		if len(scopeJSON) > 0 {
			var sc sandbox.Scope
			if err := json.Unmarshal(scopeJSON, &sc); err == nil {
				if err := sc.ValidateBoundaries(); err != nil {
					return errResult(fmt.Sprintf("Engagement not started: scope: %v", err)), nil
				}
			}
		}

		status := pgdb.EngagementInProgress
		if requireRoE {
			status = pgdb.EngagementPlanned
		}
		out, err := store.Start(ctx, pgdb.Engagement{
			Name: name, Target: target, TargetVersion: version, Scope: scopeJSON, RoleID: roleID, Notes: notes,
			AuthorizationID: authorizationID, Opsec: opsec, Status: status,
		})
		if err != nil {
			logger.Warn("start_engagement failed", zap.Error(err))
			return errResult(fmt.Sprintf("Failed to start engagement: %v", err)), nil
		}

		var scope sandbox.Scope
		if len(scopeJSON) > 0 {
			if err := json.Unmarshal(scopeJSON, &scope); err != nil {
				logger.Warn("start_engagement: scope JSON failed to parse, leaving scope unset",
					zap.Int64("engagement_id", out.ID),
					zap.Error(err))
			}
		}
		targetIDStr := ""
		if out.TargetID.Valid {
			targetIDStr = out.TargetID.UUID.String()
		}

		planned := out.Status == pgdb.EngagementPlanned
		if planned {
			seedRoEDraft(ctx, roes, out.ID, scopeJSON, logger)
		}
		if binder := sandbox.BinderFromContext(ctx); binder != nil {
			st := out.BindState()
			st.Scope = scope
			sandbox.BindTo(binder, out.ID, targetIDStr, out.Target, st)
		} else {

			logger.Warn("start_engagement: no scope binder on context — scope will NOT be enforced for this caller",
				zap.Int64("engagement_id", out.ID),
				zap.Bool("scope_requested", !scope.IsEmpty()),
			)
		}
		if conn := mcp.ConnectionFromContext(ctx); conn != nil {

			if roleID != "" && roleToolsFor != nil {
				if tools := roleToolsFor(roleID); len(tools) > 0 {
					conn.SetToolACL(tools)
					logger.Info("Tool ACL bound to MCP connection",
						zap.String("conn_id", conn.ID),
						zap.String("role_id", roleID),
						zap.Int("allowed_tools", len(tools)),
					)
				}
			}
			if sessions != nil {
				bctx, bcancel := context.WithTimeout(context.Background(), 5*time.Second)
				if err := sessions.UpdateBinding(bctx, conn.ID, out.ID, targetIDStr); err != nil {
					logger.Warn("Failed to persist MCP session binding",
						zap.String("conn_id", conn.ID), zap.Int64("engagement_id", out.ID), zap.Error(err))
				}
				bcancel()
			}
			logger.Info("Engagement bound to MCP connection",
				zap.Int64("engagement_id", out.ID),
				zap.String("conn_id", conn.ID),
				zap.Bool("scope_enforced", !scope.IsEmpty()),
			)
		}

		if bus != nil {
			source, connID := sourceFromContext(ctx)
			bus.Publish(events.ActivityEvent{
				Type:         events.TypeEngagementStarted,
				Source:       source,
				ConnID:       connID,
				Status:       events.StatusCompleted,
				ToolName:     mcp.ToolStartEngagement,
				EngagementID: out.ID,
				TargetID:     targetIDStr,
				Title:        out.Name,
				Payload: map[string]any{
					"name":           out.Name,
					"target":         out.Target,
					"scope_enforced": !scope.IsEmpty(),
				},
			})
		}

		return jsonResult(map[string]interface{}{
			"id":             out.ID,
			"name":           out.Name,
			"target":         out.Target,
			"status":         out.Status,
			"started_at":     out.StartedAt,
			"scope_enforced": !scope.IsEmpty(),
			"opsec":          out.Opsec,
			"message":        startMessage(out.ID, out.Target, !scope.IsEmpty(), planned),
		}), nil
	})

	registerSetEngagementOpsec(mcpServer, store, bus, logger)

	finishTool := toolapi.Tool{
		Name:             mcp.ToolFinishEngagement,
		ShortDescription: "Mark an engagement complete (or aborted) and stamp finished_at.",
		Description: "Flip status to complete (default) or aborted, stamp finished_at, " +
			"and optionally append closing notes. diff queries use " +
			"finished engagements as the baseline / current pair.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"id":     map[string]interface{}{"type": "integer", "description": "Engagement ID (required)."},
				"status": map[string]interface{}{"type": "string", "description": "complete|aborted (default complete).", "enum": pgdb.ValidEngagementStatuses},
				"notes":  map[string]interface{}{"type": "string", "description": "Optional closing notes (appended to existing notes)."},
			},
			"required": []string{"id"},
		},
	}
	mcpServer.RegisterTool(finishTool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		if store == nil {
			return errResult("Engagement tools require Postgres."), nil
		}
		id, ok := toInt64(args["id"])
		if !ok {
			return errResult("Missing or invalid `id`."), nil
		}
		status, _ := args["status"].(string)
		var notesPtr *string
		if v, ok := args["notes"].(string); ok && strings.TrimSpace(v) != "" {
			notesPtr = &v
		}
		parentCtx := ctx
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		out, record, err := store.FinishWithOutcome(ctx, id, status, notesPtr, outcomes)
		if err != nil {
			return errResult(err.Error()), nil
		}
		var artifactReport artifactledger.Report
		var artifactErr error
		if len(closeout) > 0 && closeout[0] != nil {
			cctx, ccancel := context.WithTimeout(parentCtx, 2*time.Minute)
			artifactReport, artifactErr = closeout[0](cctx, out.ID)
			ccancel()
			if artifactErr != nil {
				logger.Warn("Artifact close-out failed after finish", zap.Int64("engagement_id", out.ID), zap.Error(artifactErr))
			}
		}
		// Its scheduled jobs stop with it (the scheduler also refuses to run jobs
		// of an engagement that is no longer in progress).
		if jobs != nil {
			if n, jerr := jobs.DisableForEngagement(ctx, out.ID); jerr != nil {
				logger.Warn("Failed to disable the finished engagement's scheduled jobs",
					zap.Int64("engagement_id", out.ID), zap.Error(jerr))
			} else if n > 0 {
				logger.Info("Disabled the finished engagement's scheduled jobs",
					zap.Int64("engagement_id", out.ID), zap.Int64("jobs", n))
			}
		}
		// Its sandbox container goes too: nothing it held reaches a later engagement.
		if releaseSandbox != nil {
			releaseSandbox(ctx, out.ID)
		}

		if binder := sandbox.BinderFromContext(ctx); binder != nil {
			binder.Unbind()
		}
		if conn := mcp.ConnectionFromContext(ctx); conn != nil {
			if sessions != nil {
				bctx, bcancel := context.WithTimeout(context.Background(), 5*time.Second)
				if err := sessions.UpdateBinding(bctx, conn.ID, 0, ""); err != nil {
					logger.Warn("Failed to persist MCP session unbinding",
						zap.String("conn_id", conn.ID), zap.Error(err))
				}
				bcancel()
			}
			logger.Info("Engagement unbound from MCP connection",
				zap.Int64("engagement_id", out.ID), zap.String("conn_id", conn.ID))
		}
		if bus != nil {
			source, connID := sourceFromContext(ctx)
			tgt := ""
			if out.TargetID.Valid {
				tgt = out.TargetID.UUID.String()
			}
			payload := map[string]any{"status": out.Status}
			if out.FinishedAt != nil {
				payload["finished_at"] = *out.FinishedAt
			}
			bus.Publish(events.ActivityEvent{
				Type:         events.TypeEngagementFinished,
				Source:       source,
				ConnID:       connID,
				Status:       events.StatusCompleted,
				ToolName:     mcp.ToolFinishEngagement,
				EngagementID: out.ID,
				TargetID:     tgt,
				Title:        out.Name,
				Payload:      payload,
			})
			// The ledger was written in the finish transaction; announce it so
			// the learning loop can pick the engagement up.
			if record.EngagementID != 0 {
				bus.Publish(events.ActivityEvent{
					Type:         events.TypeEngagementOutcome,
					Source:       source,
					ConnID:       connID,
					Status:       events.StatusCompleted,
					ToolName:     mcp.ToolFinishEngagement,
					EngagementID: out.ID,
					TargetID:     tgt,
					Title:        out.Name,
					Payload: map[string]any{
						"tool_calls":       record.Cost.ToolCalls,
						"tool_duration_ms": record.Cost.ToolDurationMS,
						"computed_at":      record.ComputedAt,
					},
				})
			}
		}
		result := engagementToMap(out)
		if len(closeout) > 0 && closeout[0] != nil {
			result["artifacts_torn_down"] = artifactReport.TornDown
			result["artifacts_outstanding"] = artifactReport.Outstanding
			result["artifact_report"] = artifactReport.Artifacts
			if artifactReport.Artifacts == nil {
				result["artifact_report"] = []artifactledger.Result{}
			}
			if artifactErr != nil {
				result["artifact_closeout_error"] = artifactErr.Error()
			}
		}
		return jsonResult(result), nil
	})

	getTool := toolapi.Tool{
		Name:             mcp.ToolGetEngagement,
		ShortDescription: "Fetch a single engagement by ID.",
		Description: "Return one engagement with full state, including asset_classes: what the operator has declared " +
			"its assets are worth (criticality, data held), its own and its target's. Weigh your plan by them; only the " +
			"operator declares them. 404-style error if missing.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"id": map[string]interface{}{"type": "integer", "description": "Engagement ID (required)."},
			},
			"required": []string{"id"},
		},
	}
	mcpServer.RegisterTool(getTool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		if store == nil {
			return errResult("Engagement tools require Postgres."), nil
		}
		id, ok := toInt64(args["id"])
		if !ok {
			return errResult("Missing or invalid `id`."), nil
		}
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		out, err := store.Get(ctx, id)
		if err != nil {
			return errResult(err.Error()), nil
		}
		m := engagementToMap(out)
		if classes, err := assetClasses.ForEngagement(ctx, id); err != nil {
			logger.Warn("get_engagement: asset classes unavailable", zap.Int64("engagement_id", id), zap.Error(err))
		} else {
			m["asset_classes"] = append([]pgdb.AssetClass{}, classes...)
		}
		return jsonResult(m), nil
	})

	outcomeTool := toolapi.Tool{
		Name:             mcp.ToolEngagementOutcome,
		ShortDescription: "Fetch an engagement's outcome ledger: the structured, reproducible record of what it produced.",
		Description: "Return the stored outcome ledger for a finished (or aborted) engagement: findings by triage " +
			"status and severity, retest results, exploit-attempt outcomes and failure causes, scope and ATT&CK " +
			"coverage, tool-call cost, and priority mix — computed from recorded facts at close, with no model " +
			"judgment. Read-only and local: it never touches a target. 404-style error when the engagement has no " +
			"ledger (it is still open, or was closed before the ledger landed).",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"engagement_id": map[string]interface{}{"type": "integer", "description": "Engagement ID (required)."},
			},
			"required": []string{"engagement_id"},
		},
	}
	mcpServer.RegisterTool(outcomeTool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		if outcomes == nil {
			return errResult("Engagement tools require Postgres."), nil
		}
		id, ok := toInt64(args["engagement_id"])
		if !ok || id <= 0 {
			return errResult("Missing or invalid `engagement_id`."), nil
		}
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		o, err := outcomes.Get(ctx, id)
		if err != nil {
			return errResult(err.Error()), nil
		}
		return jsonResult(o), nil
	})

	linkTool := toolapi.Tool{
		Name:             mcp.ToolLinkFindings,
		ShortDescription: "Add a kill-chain edge between two findings in the same engagement.",
		Description: "Record a directed relationship from one vulnerability to another " +
			"(both must already exist in the named engagement). Use this when one finding " +
			"enables / escalates / pivots to another — will surface these as the " +
			"engagement's attack graph. Common relations: enables | escalates_via | " +
			"exfiltrates_via | pivots_to | bypasses.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"engagement_id":   map[string]interface{}{"type": "integer", "description": "Engagement both findings belong to (required)."},
				"from_finding_id": map[string]interface{}{"type": "integer", "description": "Source vulnerability ID (required)."},
				"to_finding_id":   map[string]interface{}{"type": "integer", "description": "Target vulnerability ID (required)."},
				"relation":        map[string]interface{}{"type": "string", "description": "Relation label, e.g. 'enables', 'escalates_via', 'pivots_to' (required)."},
				"notes":           map[string]interface{}{"type": "string", "description": "Optional one-line context for the edge."},
			},
			"required": []string{"engagement_id", "from_finding_id", "to_finding_id", "relation"},
		},
	}
	mcpServer.RegisterTool(linkTool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		if store == nil {
			return errResult("Engagement tools require Postgres."), nil
		}
		engID, okE := toInt64(args["engagement_id"])
		fromID, okF := toInt64(args["from_finding_id"])
		toID, okT := toInt64(args["to_finding_id"])
		if !okE || !okF || !okT {
			return errResult("engagement_id / from_finding_id / to_finding_id are all required integers."), nil
		}
		relation, _ := args["relation"].(string)
		notes, _ := args["notes"].(string)

		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		edgeID, err := store.LinkFindings(ctx, engID, fromID, toID, relation, notes)
		if err != nil {
			logger.Warn("link_findings rejected", zap.Error(err))
			return errResult(err.Error()), nil
		}
		if bus != nil {
			source, connID := sourceFromContext(ctx)
			bus.Publish(events.ActivityEvent{
				Type:         events.TypeFindingLinked,
				Source:       source,
				ConnID:       connID,
				Status:       events.StatusCompleted,
				ToolName:     mcp.ToolLinkFindings,
				EngagementID: engID,
				Payload: map[string]any{
					"edge_id":         edgeID,
					"from_finding_id": fromID,
					"to_finding_id":   toID,
					"relation":        relation,
				},
			})
		}
		return jsonResult(map[string]interface{}{
			"id":              edgeID,
			"engagement_id":   engID,
			"from_finding_id": fromID,
			"to_finding_id":   toID,
			"relation":        relation,
			"message":         fmt.Sprintf("Linked finding %d --[%s]--> %d in engagement %d (edge #%d).", fromID, relation, toID, engID, edgeID),
		}), nil
	})

	diffTool := toolapi.Tool{
		Name:             mcp.ToolDiffEngagements,
		ShortDescription: "Diff two engagements against the same target by stable fingerprint.",
		Description: "Compare a baseline engagement to a current one by fingerprint and return three " +
			"buckets: 'not_reobserved' (in baseline, not recorded in current), 'new' (in current only — " +
			"a regression or a new discovery), 'persisted' (in both). Plus per-severity counters. Nothing " +
			"is re-run, so a finding not re-observed is not shown fixed: it may not have been looked for " +
			"again. To verify fixes, set up a retest with retest_engagement, which re-runs each finding's check.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"baseline_engagement_id": map[string]interface{}{"type": "integer", "description": "The 'before' engagement ID (required)."},
				"current_engagement_id":  map[string]interface{}{"type": "integer", "description": "The 'after' engagement ID (required)."},
			},
			"required": []string{"baseline_engagement_id", "current_engagement_id"},
		},
	}
	mcpServer.RegisterTool(diffTool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		if store == nil {
			return errResult("Engagement tools require Postgres."), nil
		}
		base, okB := toInt64(args["baseline_engagement_id"])
		curr, okC := toInt64(args["current_engagement_id"])
		if !okB || !okC {
			return errResult("baseline_engagement_id and current_engagement_id are required integers."), nil
		}
		ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		diff, err := store.DiffEngagements(ctx, base, curr)
		if err != nil {
			return errResult(err.Error()), nil
		}
		return jsonResult(diff), nil
	})

	historyTool := toolapi.Tool{
		Name:             mcp.ToolEngagementHistory,
		ShortDescription: "List engagements for a target, newest first.",
		Description: "Return all engagements for the named target, sorted by start time " +
			"descending. Useful when picking the right baseline for a diff_engagements call.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"target": map[string]interface{}{"type": "string", "description": "Canonical target hostname/URL/CIDR (required)."},
				"limit":  map[string]interface{}{"type": "integer", "description": "Max engagements to return. 0 or unset = no cap."},
			},
			"required": []string{"target"},
		},
	}
	mcpServer.RegisterTool(historyTool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		if store == nil {
			return errResult("Engagement tools require Postgres."), nil
		}
		target, _ := args["target"].(string)
		if strings.TrimSpace(target) == "" {
			return errResult("Missing `target`."), nil
		}
		limit := 0
		if v, ok := toInt64(args["limit"]); ok {
			limit = int(v)
		}
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		rows, err := store.History(ctx, target, limit)
		if err != nil {
			return errResult(err.Error()), nil
		}
		out := make([]map[string]interface{}, 0, len(rows))
		for _, r := range rows {
			out = append(out, engagementToMap(r))
		}
		return jsonResult(map[string]interface{}{
			"target":      target,
			"count":       len(out),
			"engagements": out,
		}), nil
	})

	traverseTool := toolapi.Tool{
		Name:             mcp.ToolTraverseKillChain,
		ShortDescription: "Walk the kill-chain graph forward from a finding (recursive CTE, cycle-safe).",
		Description: "Starting at from_finding_id, follow kill_chain_edges forward up to " +
			"max_depth hops (default 5). Returns the visited findings with the path of " +
			"relations taken. Cycle-safe (rejects re-visits). Use this to surface multi-step " +
			"attack paths — initial foothold → priv-esc → data exfil, etc.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"from_finding_id": map[string]interface{}{"type": "integer", "description": "Starting vulnerability ID (required)."},
				"max_depth":       map[string]interface{}{"type": "integer", "description": "Max hops to traverse. Default 5."},
			},
			"required": []string{"from_finding_id"},
		},
	}
	mcpServer.RegisterTool(traverseTool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		if store == nil {
			return errResult("Engagement tools require Postgres."), nil
		}
		from, ok := toInt64(args["from_finding_id"])
		if !ok {
			return errResult("Missing or invalid `from_finding_id`."), nil
		}
		depth := 0
		if v, ok := toInt64(args["max_depth"]); ok {
			depth = int(v)
		}
		ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		nodes, err := store.TraverseKillChain(ctx, from, depth)
		if err != nil {
			return errResult(err.Error()), nil
		}
		return jsonResult(map[string]interface{}{
			"from_finding_id": from,
			"max_depth":       depth,
			"nodes":           nodes,
			"count":           len(nodes),
		}), nil
	})

	assetGraphTool := toolapi.Tool{
		Name:             mcp.ToolGetAssetGraph,
		ShortDescription: "The engagement's asset graph: domains, hosts, services, findings and attempts, linked.",
		Description: "Return the engagement's asset graph, derived from what it recorded: the domains in its scope, " +
			"the subdomains and URLs OSINT found, the hosts and services discovery found, and the findings and " +
			"exploit attempts against them. Every edge names the rule that drew it (a target naming a host and " +
			"port, a hostname, a declared link) and its confidence. A finding or attempt no host accounts for is " +
			"kept, marked unattached: record its target as the host or host:port it was found on to attach it. " +
			"Labels come from targets and are untrusted. Pass engagement_id, or rely on the session's bound engagement.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"engagement_id": map[string]interface{}{"type": "integer", "description": "Engagement ID. Optional when the session is bound to one."},
			},
		},
	}
	mcpServer.RegisterTool(assetGraphTool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		if store == nil {
			return errResult("Engagement tools require Postgres."), nil
		}
		engID, _ := toInt64(args["engagement_id"])
		if engID == 0 {
			engID, _, _ = sandbox.AttributionFromContext(ctx)
		}
		if engID == 0 {
			return errResult("get_asset_graph needs an engagement: pass `engagement_id`, or start_engagement first."), nil
		}
		ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		g, err := store.AssetGraph(ctx, engID)
		if err != nil {
			return errResult(err.Error()), nil
		}
		return jsonResult(g), nil
	})

	registerListAuthorizations(mcpServer, authorizations)

	logger.Info("Engagement tools registered",
		zap.Strings("tools", []string{
			mcp.ToolStartEngagement,
			mcp.ToolFinishEngagement,
			mcp.ToolGetEngagement,
			mcp.ToolEngagementOutcome,
			mcp.ToolLinkFindings,
			mcp.ToolDiffEngagements,
			mcp.ToolEngagementHistory,
			mcp.ToolTraverseKillChain,
			mcp.ToolGetAssetGraph,
			mcp.ToolListAuthorizations,
		}),
		zap.Bool("postgres_available", store != nil),
	)
}

func engagementToMap(e pgdb.Engagement) map[string]interface{} {
	m := map[string]interface{}{
		"id":             e.ID,
		"name":           e.Name,
		"target":         e.Target,
		"target_version": e.TargetVersion,
		"role_id":        e.RoleID,
		"status":         e.Status,
		"notes":          e.Notes,
		"started_at":     e.StartedAt,
	}
	if e.FinishedAt != nil {
		m["finished_at"] = *e.FinishedAt
	}
	if len(e.Scope) > 0 {
		m["scope"] = json.RawMessage(e.Scope)
	}
	if e.TargetID.Valid {
		m["target_id"] = e.TargetID.UUID.String()
	}
	if e.TargetName != "" {
		m["target_name"] = e.TargetName
	}
	return m
}

func coerceInt64(raw any) (int64, error) {
	switch v := raw.(type) {
	case float64:
		return int64(v), nil
	case int64:
		return v, nil
	case int:
		return int64(v), nil
	case string:
		return strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	default:
		return 0, fmt.Errorf("expected a number, got %T", raw)
	}
}

// sameTarget reports whether a start_engagement target names the pinned target.
// An unknown target is a different target.
func sameTarget(ctx context.Context, targets *pgdb.Targets, target, pinnedTargetID string) bool {
	if targets == nil {
		return false
	}
	t, err := targets.GetByPrimaryIdentifier(ctx, strings.TrimSpace(target))
	return err == nil && t.ID.String() == pinnedTargetID
}

func startMessage(id int64, target string, scoped, planned bool) string {
	msg := fmt.Sprintf("Started engagement #%d against %s. Scope enforcement: %t.", id, target, scoped)
	if planned {
		msg += " The engagement is planned: this deployment requires signed Rules of Engagement, and until the " +
			"operator signs them only passive recon (tools marked passive) and tools that never touch a target run. " +
			"The scope you gave is draft v1; complete it with propose_roe (scope, tool rules, opsec, narrative) and " +
			"ask the operator to sign it."
	}
	return msg
}

// seedRoEDraft opens a planned engagement's RoE draft with the scope it was
// started with. A scope the strict RoE format refuses leaves no draft; the
// agent writes one with propose_roe.
func seedRoEDraft(ctx context.Context, roes *pgdb.RoEs, engagementID int64, scope json.RawMessage, logger *zap.Logger) {
	if roes == nil {
		return
	}
	doc := []byte(`{}`)
	if len(scope) > 0 {
		doc = append(append([]byte(`{"scope":`), scope...), '}')
	}
	source, connID := eventOrigin(ctx)
	by := source
	if connID != "" {
		by = "agent:" + connID
	}
	if _, err := roes.SaveDraft(ctx, engagementID, doc, "", by); err != nil {
		logger.Warn("start_engagement: could not open the RoE draft from the start scope",
			zap.Int64("engagement_id", engagementID), zap.Error(err))
	}
}
