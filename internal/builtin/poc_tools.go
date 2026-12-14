package builtin

import (
	"context"
	"fmt"
	"strings"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"

	"go.uber.org/zap"
)

const (
	toolDraftPoC  = "draft_poc"
	toolSubmitPoC = "submit_poc"
	toolListPoCs  = "list_pocs"
)

// pocDeps are the stores and bus the PoC tools write through. There is no
// approve tool here: approval is an operator action, never an agent's.
type pocDeps struct {
	server *mcp.Server
	pocs   *pgdb.PoCArtifacts
	bus    events.Bus
	logger *zap.Logger
}

func registerPoCTools(d pocDeps) {
	if d.server == nil {
		return
	}
	if d.logger == nil {
		d.logger = zap.NewNop()
	}

	draft := toolapi.Tool{
		Name:             toolDraftPoC,
		ShortDescription: "Draft a proof-of-concept artifact from CVE documentation; inert until an operator signs it.",
		Description: "Write or revise a proof-of-concept body for the active engagement. The artifact is " +
			"provenance-carried (CVE, sources, author) but INERT: it cannot run until an operator reviews and " +
			"signs its exact body. You cannot approve it yourself. Revising an approved or submitted PoC " +
			"supersedes it and voids its approval — the new body has a new hash and needs a fresh review.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"cve_id": map[string]any{
					"type":        "string",
					"description": "The CVE this PoC exploits, e.g. CVE-2021-44228 (optional but strongly recommended).",
				},
				"language": map[string]any{
					"type":        "string",
					"enum":        []string{"python", "sh", "c", "go"},
					"description": "The language of the body. It is compiled/run only inside the sandbox.",
				},
				"body": map[string]any{
					"type":        "string",
					"description": "The PoC source, verbatim. It takes the target as its first argument. Never runs outside the sandbox.",
				},
				"source_refs": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string"},
					"description": "Advisory URLs or identifiers the PoC was built from, for provenance.",
				},
				"predicate_kind": map[string]any{
					"type":        "string",
					"enum":        []string{"output_contains", "output_matches"},
					"description": "How success will be proven, declared with the artifact.",
				},
				"predicate_marker": map[string]any{
					"type":        "string",
					"description": "The literal string or pattern that proves success, matching predicate_kind.",
				},
				"poc_id": map[string]any{
					"type":        "integer",
					"description": "Revise an existing PoC by id. Revising an approved/submitted one supersedes it.",
				},
			},
			"required": []string{"language", "body"},
		},
	}
	d.server.RegisterTool(draft, func(ctx context.Context, args map[string]any) (*toolapi.ToolResult, error) {
		return draftPoC(ctx, d, args)
	})

	submit := toolapi.Tool{
		Name:             toolSubmitPoC,
		ShortDescription: "Submit a drafted proof-of-concept for operator review.",
		Description: "Move a draft PoC to submitted, where the operator's review queue picks it up. " +
			"Submission alone does not make it runnable: only an operator's signed approval of its exact body does.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"poc_id": map[string]any{"type": "integer", "description": "The draft PoC to submit (required)."},
			},
			"required": []string{"poc_id"},
		},
	}
	d.server.RegisterTool(submit, func(ctx context.Context, args map[string]any) (*toolapi.ToolResult, error) {
		return submitPoC(ctx, d, args)
	})

	list := toolapi.Tool{
		Name:             toolListPoCs,
		ShortDescription: "List this engagement's proof-of-concept artifacts and their review status.",
		Description: "List PoCs for the active engagement, newest first, with their status " +
			"(draft | submitted | approved | rejected | superseded) and review provenance. A PoC is runnable " +
			"only when approved.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"status": map[string]any{
					"type":        "string",
					"enum":        []string{"draft", "submitted", "approved", "rejected", "superseded"},
					"description": "Filter by status; omit for all.",
				},
				"limit": map[string]any{"type": "integer", "description": "Maximum rows (default 50)."},
			},
		},
	}
	d.server.RegisterTool(list, func(ctx context.Context, args map[string]any) (*toolapi.ToolResult, error) {
		return listPoCs(ctx, d, args)
	})
	d.logger.Info("PoC tools registered",
		zap.String("draft", toolDraftPoC), zap.String("submit", toolSubmitPoC), zap.String("list", toolListPoCs))
}

func pocErr(msg string) *toolapi.ToolResult {
	return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: msg}}, IsError: true}
}

func draftPoC(ctx context.Context, d pocDeps, args map[string]any) (*toolapi.ToolResult, error) {
	if d.pocs == nil {
		return pocErr("PoCs require Postgres to be configured."), nil
	}
	engID, _, _ := sandbox.AttributionFromContext(ctx)
	if engID == 0 {
		return pocErr("No active engagement. Call start_engagement first — a PoC must be attributable to an engagement."), nil
	}
	source, connID := eventOrigin(ctx)
	draftedBy := "agent"
	if connID != "" {
		draftedBy = "agent:" + connID
	}

	refs, refErr := sourceRefsArg(args["source_refs"])
	if refErr != "" {
		return pocErr(refErr), nil
	}
	rec, err := d.pocs.Draft(ctx, pgdb.DraftPoCInput{
		EngagementID:  engID,
		CVEID:         strings.TrimSpace(stringArg(args["cve_id"])),
		SourceRefs:    refs,
		Language:      strings.TrimSpace(stringArg(args["language"])),
		Body:          stringArg(args["body"]),
		PredicateKind: strings.TrimSpace(stringArg(args["predicate_kind"])),
		PredicateMark: stringArg(args["predicate_marker"]),
		DraftedBy:     draftedBy,
		ReviseID:      int64OrZero(optionalInt64(args["poc_id"])),
	})
	if err != nil {
		return pocErr(fmt.Sprintf("PoC draft not saved: %v", err)), nil
	}
	if d.bus != nil {
		d.bus.Publish(events.ActivityEvent{
			Type: events.TypePoCDrafted, Source: source, ConnID: connID, Status: events.StatusCompleted,
			EngagementID: engID, Title: fmt.Sprintf("PoC #%d drafted (%s)", rec.ID, rec.Language),
			Payload: map[string]any{
				"poc_id": rec.ID, "status": rec.Status, "language": rec.Language,
				"body_sha256": rec.BodySHA256, "drafted_by": rec.DraftedBy,
			},
		})
	}
	return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: fmt.Sprintf(
		"PoC #%d drafted (%s, body sha256 %s). It is inert: nothing runs until an operator reviews and "+
			"signs this exact body. Submit it with submit_poc when it is ready for review.",
		rec.ID, rec.Language, rec.BodySHA256)}}}, nil
}

func submitPoC(ctx context.Context, d pocDeps, args map[string]any) (*toolapi.ToolResult, error) {
	if d.pocs == nil {
		return pocErr("PoCs require Postgres to be configured."), nil
	}
	engID, _, _ := sandbox.AttributionFromContext(ctx)
	if engID == 0 {
		return pocErr("No active engagement. Call start_engagement first."), nil
	}
	id := optionalInt64(args["poc_id"])
	if id == nil {
		return pocErr("poc_id is required."), nil
	}
	rec, err := d.pocs.Submit(ctx, *id, engID)
	if err != nil {
		return pocErr(fmt.Sprintf("PoC not submitted: %v", err)), nil
	}
	if d.bus != nil {
		source, connID := eventOrigin(ctx)
		d.bus.Publish(events.ActivityEvent{
			Type: events.TypePoCSubmitted, Source: source, ConnID: connID, Status: events.StatusCompleted,
			EngagementID: engID, Title: fmt.Sprintf("PoC #%d submitted for review", rec.ID),
			Payload: map[string]any{
				"poc_id": rec.ID, "status": rec.Status, "body_sha256": rec.BodySHA256,
			},
		})
	}
	return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: fmt.Sprintf(
		"PoC #%d submitted. An operator must review and sign its exact body (sha256 %s) before it can run.",
		rec.ID, rec.BodySHA256)}}}, nil
}

func listPoCs(ctx context.Context, d pocDeps, args map[string]any) (*toolapi.ToolResult, error) {
	if d.pocs == nil {
		return pocErr("PoCs require Postgres to be configured."), nil
	}
	engID, _, _ := sandbox.AttributionFromContext(ctx)
	if engID == 0 {
		return pocErr("No active engagement. Call start_engagement first."), nil
	}
	limit := 50
	if n := optionalInt64(args["limit"]); n != nil && *n > 0 {
		limit = int(*n)
	}
	status := strings.TrimSpace(stringArg(args["status"]))
	items, err := d.pocs.List(ctx, engID, status, limit)
	if err != nil {
		return pocErr(fmt.Sprintf("could not list PoCs: %v", err)), nil
	}
	type row struct {
		ID            int64  `json:"id"`
		CVEID         string `json:"cve_id,omitempty"`
		Language      string `json:"language"`
		Status        string `json:"status"`
		BodySHA256    string `json:"body_sha256"`
		DraftedBy     string `json:"drafted_by"`
		ReviewedBy    string `json:"reviewed_by,omitempty"`
		PredicateKind string `json:"predicate_kind,omitempty"`
	}
	rows := make([]row, 0, len(items))
	for _, p := range items {
		rows = append(rows, row{
			ID: p.ID, CVEID: p.CVEID, Language: p.Language, Status: p.Status,
			BodySHA256: p.BodySHA256, DraftedBy: p.DraftedBy, ReviewedBy: p.ReviewedBy, PredicateKind: p.PredicateKind,
		})
	}
	return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: mustJSONText(rows)}}}, nil
}

// sourceRefsArg validates a source_refs argument: every element must be a
// non-empty string. It returns the refs and "" when valid, or the refusal text.
func sourceRefsArg(raw any) ([]any, string) {
	v, ok := raw.([]any)
	if !ok || v == nil {
		return nil, ""
	}
	out := make([]any, 0, len(v))
	for _, e := range v {
		s, ok := e.(string)
		if !ok || strings.TrimSpace(s) == "" {
			return nil, "source_refs must be a list of non-empty strings (advisory URLs or identifiers)."
		}
		out = append(out, s)
	}
	return out, ""
}

func mustJSONText(v any) string {
	return string(mustJSON(v))
}

// int64OrZero dereferences p, or returns 0 when p is nil.
func int64OrZero(p *int64) int64 {
	if p == nil {
		return 0
	}
	return *p
}
