package builtin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"go.uber.org/zap"

	"tester-harness/internal/assets"
	"tester-harness/internal/attest"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/mcp"
	"tester-harness/internal/opsecprofile"
	"tester-harness/internal/roe"
	"tester-harness/internal/roe/preset"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"
)

// registerRoETools lets the agent draft the bound engagement's Rules of
// Engagement and read the version in force. Only the operator signs.
func registerRoETools(mcpServer *mcp.Server, roes *pgdb.RoEs, bus events.Bus, logger *zap.Logger) {
	mcpServer.RegisterTool(toolapi.Tool{
		Name:             mcp.ToolProposeRoE,
		ShortDescription: "Draft the bound engagement's Rules of Engagement for the operator to sign.",
		Description: "Write the draft Rules of Engagement (RoE) for the engagement this session is bound to; calling it again " +
			"replaces the draft. The operator reviews and signs it in the dashboard; you cannot sign it. Signing makes " +
			"the draft's scope the engagement's scope, its tool rules the engagement's allow/ask/deny rules, and its " +
			"opsec the engagement's posture, and moves a planned engagement to in_progress. Copy the scope from the " +
			"signed client authorization (list_authorizations returns it); do not widen it. The result says whether the " +
			"draft is ready to sign and whether its scope is within the authorization's: a draft reaching outside it " +
			"cannot be signed, and outside names the entry to fix.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"document": map[string]interface{}{
					"type":        "object",
					"description": "The RoE. Unknown fields are refused.",
					"properties": map[string]interface{}{
						"scope": map[string]interface{}{"type": "object", "description": "What may be tested, in start_engagement's scope format " +
							"(cidrs, hostnames, url_globs, deny, windows, rate_limits, require_approval, ...). It must name targets to be signed."},
						"tools": map[string]interface{}{
							"type":        "array",
							"description": "Tool rules: allow pre-approves (no prompt), ask needs the operator's approval, deny refuses.",
							"items": map[string]interface{}{
								"type": "object",
								"properties": map[string]interface{}{
									"match_type": map[string]interface{}{"type": "string", "enum": []string{"tool", "argv", "regex"},
										"description": `tool: a glob on the tool or program name; argv: leading words as a JSON array, e.g. ["sqlmap"]; regex: searched in the command line.`},
									"pattern": map[string]interface{}{"type": "string"},
									"action":  map[string]interface{}{"type": "string", "enum": []string{"allow", "ask", "deny"}},
									"reason":  map[string]interface{}{"type": "string", "description": "Why; shown when the rule asks or denies."},
								},
								"required": []string{"match_type", "pattern", "action"},
							},
						},
						"opsec": map[string]interface{}{"type": "string", "enum": opsecprofile.Postures(), "description": "The engagement's posture once signed."},
						"permitted_dangerous_classes": map[string]interface{}{
							"type":        "array",
							"description": "Explicit opt-ins for dangerous tool classes. An omitted or empty list permits none.",
							"items":       map[string]interface{}{"type": "string", "enum": roe.DangerousClasses},
							"uniqueItems": true,
						},
						"evidence": map[string]interface{}{
							"type": "object",
							"description": "What is recorded beyond tool output: http_capture records each HTTP exchange the tools make " +
								"with a target (full requests and responses, masked and capped; needs the egress gateway), screenshots " +
								"records screenshots of the web targets in scope. Both record the client's data. Absent records neither. " +
								"Propose it only if the client agreed to it.",
							"properties": map[string]interface{}{
								"http_capture": map[string]interface{}{"type": "boolean"},
								"screenshots":  map[string]interface{}{"type": "boolean"},
							},
						},
						"approvals": map[string]interface{}{
							"type": "object",
							"description": "Who must approve held actions: separation_of_duties bars the operator who signs these rules " +
								"from approving what they cover; quorum (1 to 3) is how many distinct operators must; applies_to is " +
								"high_risk (default) or all. Signing needs enough enrolled operators. Propose it only if the client asked.",
							"properties": map[string]interface{}{
								"separation_of_duties": map[string]interface{}{"type": "boolean"},
								"quorum":               map[string]interface{}{"type": "integer", "minimum": 1, "maximum": 3},
								"applies_to":           map[string]interface{}{"type": "string", "enum": []string{"high_risk", "all"}},
							},
						},
						"deviation": map[string]interface{}{
							"type": "object",
							"description": "How far off these rules the engagement may stray. A deviation is an action the operator approves " +
								"although nothing here planned it: a command no tool rule decided (tools), or an exploit off the plan " +
								"(exploits). ask holds it for the operator, deny refuses it; max_approved caps how many may be approved " +
								"under this version (0: no cap). Absent asks for both, uncapped.",
							"properties": map[string]interface{}{
								"tools":        map[string]interface{}{"type": "string", "enum": []string{"ask", "deny"}},
								"exploits":     map[string]interface{}{"type": "string", "enum": []string{"ask", "deny"}},
								"max_approved": map[string]interface{}{"type": "integer", "minimum": 0},
							},
						},
						"exploits": map[string]interface{}{
							"type": "array",
							"description": "The catalogue exploits the engagement may run, each with an optional attempt cap. Once signed, only " +
								"these run, each until its executed attempts reach max_attempts (dry runs do not count). Every module must be " +
								"in the exploit catalogue when the operator signs.",
							"items": map[string]interface{}{
								"type": "object",
								"properties": map[string]interface{}{
									"technique":    map[string]interface{}{"type": "string", "description": "A module path from the exploit catalogue, as run_exploit takes it."},
									"max_attempts": map[string]interface{}{"type": "integer", "minimum": 1, "description": "Executed attempts allowed across the engagement; omit for no cap."},
									"rationale":    map[string]interface{}{"type": "string"},
								},
								"required": []string{"technique"},
							},
						},
						"campaign": map[string]interface{}{
							"type": "array",
							"description": "The ATT&CK techniques the engagement means to exercise, each with why. Signing makes this the " +
								"engagement's campaign; coverage then shows planned against exercised.",
							"items": map[string]interface{}{
								"type": "object",
								"properties": map[string]interface{}{
									"technique": map[string]interface{}{"type": "string", "description": "An ATT&CK technique id, e.g. T1190 or T1110.001."},
									"rationale": map[string]interface{}{"type": "string"},
								},
								"required": []string{"technique"},
							},
						},
						"assets": map[string]interface{}{
							"type": "array",
							"description": "What the assets in scope are worth to the client, if they have said: signing installs these as the engagement's " +
								"asset classes. Each match must sit inside the scope. Propose only what the client or operator stated; never raise a class to " +
								"raise your findings' priority.",
							"items": map[string]interface{}{
								"type": "object",
								"properties": map[string]interface{}{
									"match":                  map[string]interface{}{"type": "object", "description": "The assets: {cidrs, hostnames (exact or .suffix), url_globs}."},
									"criticality":            map[string]interface{}{"type": "string", "enum": []string{"crown_jewel", "high", "normal", "low"}},
									"data_classes":           map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string", "enum": assets.DataClasses}},
									"availability_sensitive": map[string]interface{}{"type": "boolean", "description": "Outages hurt: prefer low-impact techniques."},
									"note":                   map[string]interface{}{"type": "string"},
								},
								"required": []string{"match", "criticality"},
							},
						},
					},
				},
				"narrative": map[string]interface{}{"type": "string", "description": "The plan in prose: objectives, approach, timing, contacts, and anything the operator should weigh before signing."},
				"preset": map[string]interface{}{"type": "string", "enum": presetNames(),
					"description": "Start from a preset: its clauses fill the draft, and any clause in `document` replaces the preset's. " +
						"detection_validation allows the beacon tests and denies every exploitation tool. Add the scope from the authorization."},
			},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		if roes == nil {
			return errResult("Rules of Engagement require Postgres. Set DATABASE_DSN or run via docker compose."), nil
		}
		engID, _, _ := sandbox.AttributionFromContext(ctx)
		if engID == 0 {
			return errResult("No engagement is bound to this session. Call start_engagement first; the RoE belongs to that engagement."), nil
		}
		doc, err := json.Marshal(args["document"])
		if err != nil {
			return errResult("document must be an object."), nil
		}
		if name := stringArg(args["preset"]); name != "" {
			if doc, err = preset.Seed(name, doc); err != nil {
				return errResult(fmt.Sprintf("Draft not saved: %v", err)), nil
			}
		} else if string(doc) == "null" {
			return errResult("document must be an object, or pass a preset."), nil
		}
		narrative, _ := args["narrative"].(string)

		source, connID := eventOrigin(ctx)
		draftedBy := "agent"
		if connID != "" {
			draftedBy = "agent:" + connID
		}
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		draft, err := roes.SaveDraft(ctx, engID, doc, narrative, draftedBy)
		if err != nil {
			if errors.Is(err, roe.ErrInvalid) || errors.Is(err, pgdb.ErrEngagementFinished) {
				return errResult(fmt.Sprintf("Draft not saved: %v", err)), nil
			}
			logger.Warn("propose_roe failed", zap.Int64("engagement_id", engID), zap.Error(err))
			return errResult("Draft not saved: the RoE store failed; try again."), nil
		}
		if bus != nil {
			bus.Publish(events.ActivityEvent{
				Type: events.TypeRoEDrafted, Source: source, ConnID: connID, Status: events.StatusCompleted,
				EngagementID: engID, Title: fmt.Sprintf("Rules of Engagement v%d drafted", draft.Version),
				Payload: map[string]any{"roe_id": draft.ID, "version": draft.Version, "drafted_by": draftedBy},
			})
		}

		ready, missing := true, ""
		fit, fitted := pgdb.AuthorizationFit{}, false
		if parsed, perr := roe.Parse(draft.Document); perr != nil {
			ready, missing = false, perr.Error()
		} else if rerr := parsed.ReadyToSign(); rerr != nil {
			ready, missing = false, rerr.Error()
		} else if scope, serr := parsed.ParsedScope(); serr == nil {
			fit, fitted = fitAuthorization(ctx, roes, engID, scope, logger)
			if fit.Within != nil && !*fit.Within {
				ready, missing = false, fit.Outside
			}
		}
		msg := fmt.Sprintf("Saved draft v%d of engagement %d's Rules of Engagement. ", draft.Version, engID)
		if ready {
			msg += "It is ready for the operator to review and sign in the dashboard; nothing changes until they do."
		} else {
			msg += "It cannot be signed yet: " + missing
		}
		out := map[string]any{
			"roe_id": draft.ID, "engagement_id": engID, "version": draft.Version, "status": draft.Status,
			"ready_to_sign": ready,
		}
		if fitted {
			out["authorization"] = fit
			msg += notMachineChecked(fit)
		}
		out["message"] = msg
		return jsonResult(out), nil
	})

	mcpServer.RegisterTool(toolapi.Tool{
		Name:             mcp.ToolGetRoE,
		ShortDescription: "Read the bound engagement's Rules of Engagement: the signed version in force and the draft.",
		Description: "Return the Rules of Engagement of the engagement this session is bound to: the signed version in force " +
			"(scope, tool rules, opsec, narrative, content hash, signer) and the open draft, if any. While the engagement " +
			"is planned, nothing that reaches the target runs until the operator signs.",
		InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{}},
	}, func(ctx context.Context, _ map[string]interface{}) (*toolapi.ToolResult, error) {
		if roes == nil {
			return errResult("Rules of Engagement require Postgres. Set DATABASE_DSN or run via docker compose."), nil
		}
		engID, _, _ := sandbox.AttributionFromContext(ctx)
		if engID == 0 {
			return errResult("No engagement is bound to this session. Call start_engagement first."), nil
		}
		planned := sandbox.PlannedFromContext(ctx)
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		current, cerr := roes.Current(ctx, engID)
		draft, derr := roes.Draft(ctx, engID)
		for _, err := range []error{cerr, derr} {
			if err != nil && !errors.Is(err, pgdb.ErrNotFound) {
				logger.Warn("get_roe failed", zap.Int64("engagement_id", engID), zap.Error(err))
				return errResult("The RoE store failed; try again."), nil
			}
		}
		out := map[string]any{"engagement_id": engID, "planned": planned, "current": nil, "draft": nil}
		if cerr == nil {
			out["current"] = current
		}
		if derr == nil {
			out["draft"] = draft
		}
		var msg string
		switch {
		case cerr == nil:
			msg = fmt.Sprintf("Rules of Engagement v%d are in force (%s).", current.Version, signoffLine(current))
		case planned:
			msg = "No Rules of Engagement are signed and the engagement is planned: only passive recon runs. Draft them with propose_roe."
		default:
			msg = "No Rules of Engagement are signed for this engagement."
		}
		doc := draft.Document
		if cerr == nil {
			doc = current.Document
		}
		if parsed, perr := roe.Parse(doc); perr == nil && (cerr == nil || derr == nil) {
			if scope, serr := parsed.ParsedScope(); serr == nil {
				if fit, ok := fitAuthorization(ctx, roes, engID, scope, logger); ok {
					out["authorization"] = fit
					msg += notMachineChecked(fit)
				}
			}
		}
		if cerr == nil {
			if n, p, err := pgdb.NewDeviationsFor(roes).Budget(ctx, current.ID); err == nil {
				out["deviations"] = map[string]any{"approved": n, "max": p.MaxApproved,
					"tools": p.Mode(roe.DeviationTool), "exploits": p.Mode(roe.DeviationExploit)}
			}
		}
		if plan, err := roes.ExploitPlan(ctx, engID); err != nil {
			logger.Warn("get_roe: exploit plan unavailable", zap.Int64("engagement_id", engID), zap.Error(err))
		} else if plan != nil {
			out["exploit_plan"] = plan
		}
		out["message"] = msg
		return jsonResult(out), nil
	})
}

// fitAuthorization checks an RoE scope against the engagement's
// authorization; ok is false when the check could not run.
func fitAuthorization(ctx context.Context, roes *pgdb.RoEs, engID int64, scope sandbox.Scope, logger *zap.Logger) (pgdb.AuthorizationFit, bool) {
	fit, err := roes.FitAuthorization(ctx, engID, scope)
	if err != nil {
		logger.Warn("RoE authorization check failed", zap.Int64("engagement_id", engID), zap.Error(err))
		return fit, false
	}
	return fit, true
}

// notMachineChecked says, when it is so, that nothing checks the scope
// against what the client signed.
func notMachineChecked(fit pgdb.AuthorizationFit) string {
	switch {
	case fit.MachineChecked:
		return ""
	case fit.AuthorizationID == nil:
		return " No client authorization is attached, so the scope is not machine-checked."
	}
	return fmt.Sprintf(" Authorization %d has no structured scope, so the scope is not machine-checked against it.", *fit.AuthorizationID)
}

// signoffLine states how an RoE version was signed, never implying more
// assurance than it has.
func signoffLine(r pgdb.RoEDocument) string {
	if r.Assurance == pgdb.AssuranceSigned {
		return fmt.Sprintf("signed by %s, key %s, signature verified", r.SignedBy, attest.ShortKeyID(r.KeyID))
	}
	return fmt.Sprintf("attested by %s, unsigned", r.SignedBy)
}

func presetNames() []string {
	var names []string
	for _, p := range preset.All() {
		names = append(names, p.Name)
	}
	return names
}
