package builtin

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/evidence"
	"tester-harness/internal/execgate"
	"tester-harness/internal/mcp"
	"tester-harness/internal/opsecprofile"
	"tester-harness/internal/redact"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"

	"go.uber.org/zap"
)

const toolGeneratePayload = "generate_payload"

type payloadDeps struct {
	server      *mcp.Server
	engagements *pgdb.Engagements
	payloads    *pgdb.PayloadArtifacts
	attempts    *pgdb.ExploitAttempts
	authz       *pgdb.Authorizations

	approvals execgate.ApprovalGate
	evidence  *evidence.Store
	// sandbox is where the generator runs when the call was not routed to an
	// engagement sandbox; the artifact is read back from the same place.
	sandbox  sandbox.Config
	redactor *redact.Redactor
	bus      events.Bus
	safeMode bool

	approvalTimeout time.Duration
	logger          *zap.Logger
}

const payloadApprovalTool = "generate_payload"

func registerPayloadTools(d payloadDeps) {
	if d.server == nil {
		return
	}
	if d.logger == nil {
		d.logger = zap.NewNop()
	}

	tool := toolapi.Tool{
		Name:             toolGeneratePayload,
		ShortDescription: "Build a payload artifact for an in-scope asset, per-artifact approval required.",
		Description: "Generate a payload for an asset in the active engagement's scope and record it with " +
			"the digest of the exact bytes. You MUST plan it first with dry_run and pass the resulting " +
			"plan_attempt_id — a payload nobody reviewed is never built. Every build requires a signed " +
			"client authorization valid right now AND a fresh operator approval for THIS artifact; neither " +
			"is inherited from the engagement. This tool does NOT deliver anything to a host: it produces " +
			"an artifact and a deconfliction record so the client's blue team can identify it.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"payload": map[string]any{
					"type":        "string",
					"description": "Payload to build, e.g. windows/x64/meterpreter/reverse_tcp (required).",
				},
				"format": map[string]any{
					"type":        "string",
					"description": "Output format: exe, elf, raw, dll, ... (required).",
				},
				"target": map[string]any{
					"type":        "string",
					"description": "The asset this payload is for (required). Must be inside the engagement's scope.",
				},
				"options": map[string]any{
					"type":        "object",
					"description": "Generator options, e.g. {\"LHOST\":\"10.0.0.1\",\"LPORT\":4444}.",
				},
				"dry_run": map[string]any{
					"type":        "boolean",
					"description": "Record the plan without building. REQUIRED as a first step; the plan's attempt id is what authorises a later build.",
				},
				"plan_attempt_id": map[string]any{
					"type":        "integer",
					"description": "The id returned by the dry run for this same payload and asset. Required to build.",
				},
				"rationale": map[string]any{
					"type":        "string",
					"description": "Why this payload for this asset. Shown to the operator who approves it (required to build).",
				},
			},
			"required": []string{"payload", "format", "target"},
		},
	}

	d.server.RegisterTool(tool, func(ctx context.Context, args map[string]any) (*toolapi.ToolResult, error) {
		return generatePayload(ctx, d, args)
	})
	d.logger.Info("Payload generation tool registered", zap.String("tool", toolGeneratePayload))
}

func generatePayload(ctx context.Context, d payloadDeps, args map[string]any) (*toolapi.ToolResult, error) {
	payload := strings.TrimSpace(stringArg(args["payload"]))
	format := strings.TrimSpace(stringArg(args["format"]))
	target := strings.TrimSpace(stringArg(args["target"]))
	rationale := strings.TrimSpace(stringArg(args["rationale"]))

	if payload == "" || format == "" || target == "" {
		return exploitErr("payload, format and target are all required."), nil
	}
	if d.payloads == nil || d.engagements == nil {
		return exploitErr("Payload generation requires Postgres to be configured."), nil
	}

	engID, _, _ := sandbox.AttributionFromContext(ctx)
	if engID == 0 {
		return exploitErr("No active engagement. Call start_engagement first — a payload must be " +
			"attributable to an engagement and an authorization."), nil
	}

	options := optionsMap(args["options"])
	safeOptions := options
	if d.redactor != nil {
		safeOptions = d.redactor.MaskCredentialKeys(d.redactor.MaskArgs("msfvenom", options))
	}

	rec := payloadRecorder{
		store: d.payloads, engID: engID, target: target,
		payload: payload, format: format, options: safeOptions,
		notes: rationale, logger: d.logger,
	}

	scope, _ := sandbox.ScopeFromContext(ctx)
	if dec := scope.Evaluate(sandbox.Request{Tool: "msfvenom", Argv: []string{target}, At: time.Now()}); !dec.Allowed {
		if _, err := rec.record(ctx, pgdb.PayloadRefused, "scope: "+dec.Reason, nil); err != nil {
			d.logger.Warn("payload refusal could not be recorded", zap.Error(err))
		}
		return exploitErr(fmt.Sprintf(
			"REFUSED — %s is outside the engagement's rules of engagement: %s. The refusal has been recorded.",
			target, dec.Reason)), nil
	}

	if boolArg(args["dry_run"]) || scope.DryRun || d.safeMode {
		return planPayload(ctx, d, rec, engID, target, payload, format, safeOptions, rationale)
	}

	if rationale == "" {
		return exploitErr("rationale is required to build a payload: the operator approving it needs to " +
			"know why this payload, for this asset."), nil
	}

	planID := optionalInt64(args["plan_attempt_id"])
	if planID == nil {
		if _, err := rec.record(ctx, pgdb.PayloadRefused, "no plan: a payload must be planned before it is built", nil); err != nil {
			d.logger.Warn("payload refusal could not be recorded", zap.Error(err))
		}
		return exploitErr("REFUSED — nothing is built that was not planned first. Call this with " +
			"dry_run to produce a plan, review it, then pass its plan_attempt_id."), nil
	}
	if why := verifyPlan(ctx, d, *planID, engID, payload, target); why != "" {
		if _, err := rec.record(ctx, pgdb.PayloadRefused, "plan: "+why, nil); err != nil {
			d.logger.Warn("payload refusal could not be recorded", zap.Error(err))
		}
		return exploitErr(fmt.Sprintf("REFUSED — %s. Plan this exact payload for this exact asset, "+
			"then build it.", why)), nil
	}
	rec.planAttemptID = planID

	authID, why := authorizationInForce(ctx, exploitDeps{
		engagements: d.engagements, authz: d.authz, logger: d.logger,
	}, engID)
	if authID == nil {
		if _, err := rec.record(ctx, pgdb.PayloadRefused, "authorization: "+why, nil); err != nil {
			d.logger.Warn("payload refusal could not be recorded", zap.Error(err))
		}
		return exploitErr(fmt.Sprintf("REFUSED — %s. Building a payload requires a signed client "+
			"authorization valid at this moment, and unlike engagement-level checks this one has no "+
			"configuration that disables it.", why)), nil
	}
	rec.authorizationID = authID

	approval, decision := awaitPayloadApproval(ctx, d, engID, payload, format, target, safeOptions, rationale)
	if approval != nil {
		rec.approvalRequestID = &approval.ID
	}
	if decision != "" {
		if _, err := rec.record(ctx, pgdb.PayloadRefused, "approval: "+decision, nil); err != nil {
			d.logger.Warn("payload refusal could not be recorded", zap.Error(err))
		}
		return exploitErr(fmt.Sprintf("REFUSED — %s. The refusal has been recorded.", decision)), nil
	}

	// The generator writes the artifact to a file in the sandbox; its log is
	// the tool result. The digest is over the file, byte for byte.
	artifactPath := "/tmp/" + opsecprofile.ArtifactName(ctx, "payload")
	argv := append(msfvenomArgs(payload, format, options), "-o", artifactPath)
	result, _, callErr := d.server.CallTool(ctx, "msfvenom", map[string]any{"additional_args": strings.Join(argv, " ")})
	body := flattenResult(result)
	if callErr != nil || (result != nil && result.IsError) {
		reason := "the generator failed"
		if callErr != nil {
			reason = callErr.Error()
		} else if body != "" {
			reason = truncate(body, 300)
		}
		if _, err := rec.record(ctx, pgdb.PayloadRefused, "generator: "+reason, nil); err != nil {
			d.logger.Warn("payload refusal could not be recorded", zap.Error(err))
		}
		return exploitErr(fmt.Sprintf("Payload generation FAILED — %s", reason)), nil
	}

	artifact, rerr := readArtifact(ctx, engagementSandbox(ctx, d.sandbox), artifactPath)
	if rerr != nil {
		if _, err := rec.record(ctx, pgdb.PayloadRefused, "artifact could not be read back: "+rerr.Error(), nil); err != nil {
			d.logger.Warn("payload refusal could not be recorded", zap.Error(err))
		}
		return exploitErr("REFUSED — the generator's artifact could not be read back, so there would be no way " +
			"to prove what was built. Nothing is recorded as generated."), nil
	}
	ref, err := d.evidence.PutBlob(artifact, evidence.MediaOctetStream)
	if err != nil || ref.Address() == "" {
		if _, err := rec.record(ctx, pgdb.PayloadRefused, "artifact could not be stored; refusing to claim a build we cannot identify", nil); err != nil {
			d.logger.Warn("payload refusal could not be recorded", zap.Error(err))
		}
		return exploitErr("REFUSED — the artifact could not be stored, so there would be no way to prove " +
			"afterwards what was built. Nothing is recorded as generated."), nil
	}
	if ref.Truncated {
		if _, err := rec.record(ctx, pgdb.PayloadRefused, "artifact larger than the evidence size cap", nil); err != nil {
			d.logger.Warn("payload refusal could not be recorded", zap.Error(err))
		}
		return exploitErr("REFUSED — the artifact is larger than the evidence size cap, and a digest of part of " +
			"it would not identify it. Nothing is recorded as generated."), nil
	}
	rec.deconfliction = deconflictionRecord(payload, format, target, safeOptions, ref.SHA256, ref.Bytes)

	art, rerr := rec.recordBuilt(ctx, "authorized, approved and planned", ref)
	if rerr != nil {
		d.logger.Error("a payload was generated but its record could not be written",
			zap.Int64("engagement_id", engID), zap.String("sha256", ref.SHA256), zap.Error(rerr))
		return exploitErr(fmt.Sprintf("The payload was generated but could NOT be recorded (%v). Treat the "+
			"artifact as unaccounted for and report it: sha256 %s", rerr, ref.SHA256)), nil
	}

	publishPayloadGenerated(ctx, d.bus, engID, art.ID, payloadTechnique(payload, format), format)

	return exploitOK(fmt.Sprintf(
		"Payload #%d generated.\n\nsha256: %s\nbytes:  %d\nfor:    %s\n\n"+
			"A deconfliction record has been stored: if the client's blue team asks whether this artifact "+
			"is yours, it can be answered from the digest alone. This tool did NOT deliver anything — "+
			"placing it on a host is a separate, separately-gated action.",
		art.ID, ref.SHA256, ref.Bytes, target)), nil
}

func planPayload(ctx context.Context, d payloadDeps, rec payloadRecorder, engID int64,
	target, payload, format string, options map[string]any, rationale string) (*toolapi.ToolResult, error) {

	if d.attempts == nil {
		return exploitErr("Planning a payload requires the exploit-attempt store."), nil
	}
	att, err := d.attempts.Record(ctx, pgdb.RecordAttemptInput{
		EngagementID: engID,
		TargetAsset:  target,
		Technique:    payloadTechnique(payload, format),
		Params:       options,
		Mode:         pgdb.AttemptModeDryRun,
		Outcome:      pgdb.OutcomePlanned,
		Notes:        rationale,
	})
	if err != nil {
		return exploitErr(fmt.Sprintf("Failed to record the payload plan: %v", err)), nil
	}
	rec.planAttemptID = &att.ID
	if _, perr := rec.record(ctx, pgdb.PayloadPlanned, "dry run — nothing was built", nil); perr != nil {
		d.logger.Warn("payload plan recorded as an attempt but not as an artifact row", zap.Error(perr))
	}

	return exploitOK(fmt.Sprintf(
		"PLANNED (dry run — nothing was built).\n\nplan_attempt_id: %d\nPayload: %s\nFormat:  %s\nTarget:  %s\n"+
			"Options: %v\n\nReview this, then call again WITHOUT dry_run and WITH plan_attempt_id=%d to "+
			"request approval and build it.", att.ID, payload, format, target, options, att.ID)), nil
}

func verifyPlan(ctx context.Context, d payloadDeps, planID, engID int64, payload, target string) string {
	if d.attempts == nil {
		return "the exploit-attempt store is not configured, so the plan cannot be verified"
	}
	att, err := d.attempts.Get(ctx, planID)
	if err != nil {
		return fmt.Sprintf("plan %d could not be loaded (%v)", planID, err)
	}
	if att.EngagementID != engID {
		return fmt.Sprintf("plan %d belongs to a different engagement", planID)
	}
	if att.Mode != pgdb.AttemptModeDryRun || att.Outcome != pgdb.OutcomePlanned {
		return fmt.Sprintf("attempt %d is not a plan", planID)
	}
	if att.Technique != payloadTechnique(payload, "") && !strings.HasPrefix(att.Technique, payloadTechnique(payload, "")) {
		return fmt.Sprintf("plan %d was for a different payload", planID)
	}
	if !strings.EqualFold(strings.TrimSpace(att.TargetAsset), strings.TrimSpace(target)) {
		return fmt.Sprintf("plan %d was for a different asset (%s)", planID, att.TargetAsset)
	}
	return ""
}

func awaitPayloadApproval(ctx context.Context, d payloadDeps, engID int64,
	payload, format, target string, options map[string]any, rationale string) (*pgdb.ApprovalRequest, string) {

	if d.approvals == nil {
		return nil, "no approval queue is configured on this deployment, and a payload is never built unreviewed"
	}
	o := execgate.OperatorApproval{Gate: d.approvals, Timeout: d.approvalTimeout}.Hold(ctx, execgate.ApprovalAsk{
		EngagementID: engID, Tool: payloadApprovalTool, Rule: execgate.RulePayloadBuild,
		Args: map[string]any{
			"payload": payload, "format": format, "target": target,
			"options": options, "rationale": rationale,
		},
		Reason: fmt.Sprintf("build %s (%s) for %s — payloads require approval per artifact", payload, format, target),
	})
	switch o.Kind {
	case execgate.OutcomeApproved:
		return &o.Request, ""
	case execgate.OutcomeNotRecorded:
		return nil, o.Refusal()
	case execgate.OutcomeExpired:
		return &o.Request, fmt.Sprintf("approval request #%d was not answered and expired; an unanswered "+
			"gate resolves as a refusal", o.Request.ID)
	}
	return &o.Request, o.Refusal()
}

func deconflictionRecord(payload, format, target string, options map[string]any, sha string, size int64) map[string]any {
	out := map[string]any{
		"sha256":       sha,
		"bytes":        size,
		"payload":      payload,
		"format":       format,
		"built_for":    target,
		"generated_at": time.Now().UTC().Format(time.RFC3339),
		"tool":         "tester-harness",
	}
	for _, k := range []string{"LHOST", "LPORT", "RHOST", "RPORT"} {
		if v, ok := options[k]; ok {
			out[strings.ToLower(k)] = v
		}
	}
	return out
}

func payloadTechnique(payload, format string) string {
	t := "payload/" + payload
	if format != "" {
		t += "@" + format
	}
	return t
}

func msfvenomArgs(payload, format string, options map[string]any) []string {
	argv := []string{"-p", payload, "-f", format}
	for _, k := range sortedKeys(options) {
		argv = append(argv, fmt.Sprintf("%s=%v", k, options[k]))
	}
	return argv
}

func sortedKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}

	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

func stringArg(raw any) string {
	s, _ := raw.(string)
	return s
}

type payloadRecorder struct {
	store             *pgdb.PayloadArtifacts
	engID             int64
	target            string
	payload           string
	format            string
	options           map[string]any
	authorizationID   *int64
	approvalRequestID *int64
	planAttemptID     *int64
	deconfliction     map[string]any
	notes             string
	logger            *zap.Logger
}

func (r payloadRecorder) record(ctx context.Context, status, decision string, _ []string) (pgdb.PayloadArtifact, error) {
	return r.write(ctx, status, decision, nil)
}

// recordBuilt records a built payload with its artifact in the evidence index.
func (r payloadRecorder) recordBuilt(ctx context.Context, decision string, ref evidence.Ref) (pgdb.PayloadArtifact, error) {
	blob := evidenceBlob(ref)
	return r.write(ctx, pgdb.PayloadGenerated, decision, &blob)
}

func (r payloadRecorder) write(ctx context.Context, status, decision string, artifact *pgdb.EvidenceBlob) (pgdb.PayloadArtifact, error) {
	var sha string
	var size *int64
	if artifact != nil {
		sha, size = artifact.SHA256, &artifact.Bytes
	}
	rec, err := r.store.Record(ctx, pgdb.RecordPayloadInput{
		EngagementID:      r.engID,
		TargetAsset:       r.target,
		Payload:           r.payload,
		Format:            r.format,
		Options:           r.options,
		AuthorizationID:   r.authorizationID,
		ApprovalRequestID: r.approvalRequestID,
		PlanAttemptID:     r.planAttemptID,
		PolicyDecision:    decision,
		ArtifactSHA256:    sha,
		ArtifactBytes:     size,
		Deconfliction:     r.deconfliction,
		Status:            status,
		Notes:             r.notes,
		Artifact:          artifact,
	})
	if err != nil && r.logger != nil {
		r.logger.Warn("could not record payload artifact",
			zap.Int64("engagement_id", r.engID), zap.String("payload", r.payload),
			zap.String("status", status), zap.Error(err))
	}
	return rec, err
}

// readArtifact reads a generated file back from the sandbox byte for byte and
// removes it there.
func readArtifact(ctx context.Context, cfg sandbox.Config, path string) ([]byte, error) {
	data, err := sandbox.Command(ctx, cfg, "cat", path).Output()
	_ = sandbox.Command(ctx, cfg, "rm", "-f", path).Run()
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return nil, errors.New("the generator wrote an empty file")
	}
	return data, nil
}
