package serve

import (
	"fmt"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
)

// approvalAudit records every approval request when it is made, and once
// more when it is approved, denied or expires, in the transaction that makes
// the change, so both are sealed by the chain. An approved deviation from the
// signed Rules of Engagement is recorded too, with the budget it draws on.
// The arguments are already masked by the gate.
func approvalAudit(change string, req pgdb.ApprovalRequest, budget *pgdb.DeviationBudget) []events.ActivityEvent {
	evs := []events.ActivityEvent{approvalEvent(change, req)}
	if budget != nil {
		evs = append(evs, deviationEvent(req, *budget))
	}
	return evs
}

func approvalEvent(change string, req pgdb.ApprovalRequest) events.ActivityEvent {
	ev := events.ActivityEvent{EngagementID: req.EngagementID, ToolName: req.ToolName, ConnID: req.ConnID}
	payload := map[string]any{events.PayloadApprovalID: req.ID, events.PayloadRule: req.Rule}
	if req.Deviation != "" {
		payload[events.PayloadDeviation] = req.Deviation
		if req.RoEID != nil {
			payload[events.PayloadRoEID] = *req.RoEID
		}
	}
	if change == pgdb.ApprovalChangeDecisionRecorded {
		ev.Type, ev.Status, ev.Source = events.TypeApprovalDecisionRecorded, req.Status, events.SourceOperator
		ev.Title = fmt.Sprintf("%s decided approval request #%d: %d of %d approvals", req.DecidedBy, req.ID, req.Approvals, req.RequiredApprovals)
		payload[events.PayloadDecidedBy] = req.DecidedBy
		payload["approvals"], payload["required_approvals"] = req.Approvals, req.RequiredApprovals
		ev.Payload = payload
		return ev
	}
	if change == pgdb.ApprovalChangeRequested {
		ev.Type, ev.Status = events.TypeApprovalRequested, pgdb.ApprovalPending
		ev.Source = events.SourceAgent
		if req.ConnID != "" {
			ev.Source = events.SourceMCPExternal
		}
		ev.Title = fmt.Sprintf("Approval #%d requested: %s", req.ID, req.ToolName)
		payload[events.PayloadArgs] = req.Args
		payload[events.PayloadReason] = req.Reason
		payload[events.PayloadExpiresAt] = req.ExpiresAt
		if req.RoEID != nil {
			payload[events.PayloadRoEID] = *req.RoEID
		}
		if req.SignoffID != nil {
			payload[events.PayloadSignoffID] = *req.SignoffID
		}
	} else {
		ev.Type, ev.Status = events.TypeApprovalDecided, req.Status
		ev.Source = events.SourceOperator
		ev.Title = fmt.Sprintf("Approval #%d %s by %s: %s", req.ID, req.Status, req.DecidedBy, req.ToolName)
		if req.Status == pgdb.ApprovalExpired {
			ev.Source = events.SourceSystem
			ev.Title = fmt.Sprintf("Approval #%d expired unanswered: %s", req.ID, req.ToolName)
		}
		payload[events.PayloadStatus] = req.Status
		payload[events.PayloadDecidedBy] = req.DecidedBy
		payload[events.PayloadNote] = req.DecisionNote
		if req.Assurance != "" {
			payload[events.PayloadAssurance] = req.Assurance
		}
		if req.DecisionSignoffID != nil {
			payload[events.PayloadDecisionSignoffID] = *req.DecisionSignoffID
		}
	}
	ev.Payload = payload
	return ev
}

// deviationEvent records an approved deviation from the signed Rules of
// Engagement, with how many deviations that version has now had against its
// cap.
func deviationEvent(req pgdb.ApprovalRequest, budget pgdb.DeviationBudget) events.ActivityEvent {
	return events.ActivityEvent{
		Type: events.TypeDeviationApproved, Source: events.SourceOperator, Status: events.StatusCompleted,
		EngagementID: req.EngagementID, ToolName: req.ToolName, ConnID: req.ConnID,
		Title: fmt.Sprintf("Deviation approved (%s) by %s: %s", req.Deviation, req.DecidedBy, req.ToolName),
		Payload: map[string]any{
			events.PayloadApprovalID: req.ID, events.PayloadDeviation: req.Deviation, events.PayloadRoEID: *req.RoEID,
			events.PayloadDecidedBy: req.DecidedBy, events.PayloadArgs: req.Args,
			"approved": budget.Approved, "max": budget.Max,
		},
	}
}

// publisher fans written records out on bus, if there is one.
func publisher(bus events.Bus) func(events.ActivityEvent) {
	return func(ev events.ActivityEvent) {
		if bus != nil {
			bus.Publish(ev)
		}
	}
}
