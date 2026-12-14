package builtin

import (
	"context"
	"fmt"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/mcp"
	"tester-harness/internal/mitigation"
	"tester-harness/internal/toolapi"

	"go.uber.org/zap"
)

type mitigationDeps struct {
	server      *mcp.Server
	mitigations *pgdb.Mitigations
	bus         events.Bus
	logger      *zap.Logger
}

// registerMitigationTools exposes the mitigation composer. Composing is
// control-plane: it reads recorded facts and returns a candidate. There is no
// tool that validates one — a recorded detection verdict or retest does that.
func registerMitigationTools(d mitigationDeps) {
	if d.server == nil || d.mitigations == nil {
		return
	}
	if d.logger == nil {
		d.logger = zap.NewNop()
	}

	d.server.RegisterTool(toolapi.Tool{
		Name:             mcp.ToolProposeMitigation,
		ShortDescription: "Compose a candidate mitigation for a confirmed finding and show its gates.",
		Description: "Compose the defensive half of the loop for one finding. The candidate is generated " +
			"deterministically — a detection rule when a validated generated rule exists, plus a remediation " +
			"template keyed on the finding's CWE or class — and returned with its two gate states. The gates " +
			"are read from recorded facts, never assumed: gate 1 passes only on an adjudicated detection whose " +
			"basis is the technique or a marker (never time and host alone); gate 2 only on a finished retest " +
			"that read fixed. Nothing here validates a mitigation; re-calling or listing re-reads the gates.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"finding_id": map[string]interface{}{"type": "integer", "description": "The finding to mitigate (required)."},
			},
			"required": []string{"finding_id"},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		id, ok := toInt64(args["finding_id"])
		if !ok || id <= 0 {
			return errResult("Missing or invalid `finding_id`."), nil
		}
		m, err := d.mitigations.Propose(ctx, id)
		if err != nil {
			return errResult(err.Error()), nil
		}
		d.publishState(ctx, m)
		return jsonResult(map[string]any{
			"mitigation": m,
			"next": "Gate 1 needs an adjudicated detection with a technique or marker basis; gate 2 " +
				"needs a finished retest that reads fixed. Neither is set by a tool.",
		}), nil
	})

	d.server.RegisterTool(toolapi.Tool{
		Name:             mcp.ToolListMitigations,
		ShortDescription: "List an engagement's mitigations with the current gate states.",
		Description: "List compositions for an engagement (or one finding) with their gates re-derived from " +
			"the recorded adjudications and retests, so a pending gate reflects the latest facts. Read-only: " +
			"nothing is validated by listing.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"engagement_id": map[string]interface{}{"type": "integer", "description": "Only this engagement's mitigations."},
				"finding_id":    map[string]interface{}{"type": "integer", "description": "Only this finding's mitigations."},
				"status":        map[string]interface{}{"type": "string", "enum": []string{mitigation.StatusCandidate, mitigation.StatusValidated, mitigation.StatusRejected}},
			},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		var filter pgdb.MitigationFilter
		if id, ok := toInt64(args["engagement_id"]); ok {
			filter.EngagementID = id
		}
		if id, ok := toInt64(args["finding_id"]); ok {
			filter.FindingID = id
		}
		if s, ok := args["status"].(string); ok {
			filter.Status = s
		}
		items, err := d.mitigations.List(ctx, filter)
		if err != nil {
			return errResult(err.Error()), nil
		}
		for i := range items {
			if items[i].Status != mitigation.StatusCandidate {
				continue
			}
			before := items[i].Status
			evaluated, err := d.mitigations.Evaluate(ctx, items[i].ID)
			if err != nil {
				return errResult(err.Error()), nil
			}
			items[i] = evaluated
			if evaluated.Status != before {
				d.publishState(ctx, evaluated)
			}
		}
		return jsonResult(map[string]any{"mitigations": items, "count": len(items)}), nil
	})
}

// publishState records the mitigation's current state. Proposal, validation
// and rejection are all accountability events: the loop must never move
// silently, and a gate that flips one is recorded where it happens.
func (d mitigationDeps) publishState(ctx context.Context, m mitigation.Mitigation) {
	if d.bus == nil {
		return
	}
	typ := events.TypeMitigationProposed
	switch m.Status {
	case mitigation.StatusValidated:
		typ = events.TypeMitigationValidated
	case mitigation.StatusRejected:
		typ = events.TypeMitigationRejected
	}
	source, connID := eventOrigin(ctx)
	if mcp.IsOperatorCall(ctx) {
		source = events.SourceOperator
	}
	title := fmt.Sprintf("Mitigation #%d for finding #%d composed (%s)", m.ID, m.FindingID, m.Kind)
	switch typ {
	case events.TypeMitigationValidated:
		title = fmt.Sprintf("Mitigation #%d for finding #%d validated by its gates", m.ID, m.FindingID)
	case events.TypeMitigationRejected:
		title = fmt.Sprintf("Mitigation #%d for finding #%d rejected by a gate", m.ID, m.FindingID)
	}
	d.bus.Publish(events.ActivityEvent{
		Type: typ, Source: source, ConnID: connID, Status: events.StatusCompleted,
		EngagementID: m.EngagementID, Title: title,
		Payload: map[string]any{
			events.PayloadMitigationID: m.ID, events.PayloadFindingID: m.FindingID,
			events.PayloadKind: m.Kind, events.PayloadGate1: m.Gate1, events.PayloadGate2: m.Gate2,
			"status": m.Status,
		},
	})
	d.logger.Info("mitigation event",
		zap.String("type", typ), zap.Int64("mitigation_id", m.ID), zap.String("status", m.Status))
}
