package serve

import (
	"testing"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
)

func TestApprovalEvents(t *testing.T) {
	roe, signoff := int64(3), int64(8)
	req := pgdb.ApprovalRequest{
		ID: 41, EngagementID: 7, ToolName: "sqlmap", Args: map[string]any{"argv": []string{"-u", "x"}},
		Reason: "asked", Rule: "intercept_ask", ConnID: "conn-1", Status: pgdb.ApprovalPending,
		ExpiresAt: time.Now(), RoEID: &roe, SignoffID: &signoff,
	}
	evs := approvalAudit(pgdb.ApprovalChangeRequested, req, nil)
	ev := evs[0]
	if len(evs) != 1 {
		t.Fatalf("a request is one event, got %d", len(evs))
	}
	if ev.Type != events.TypeApprovalRequested || ev.Source != events.SourceMCPExternal || ev.ConnID != "conn-1" ||
		ev.EngagementID != 7 || ev.Payload[events.PayloadApprovalID] != int64(41) || ev.Payload[events.PayloadRule] != "intercept_ask" ||
		ev.Payload[events.PayloadRoEID] != roe || ev.Payload[events.PayloadSignoffID] != signoff || ev.Payload[events.PayloadArgs] == nil {
		t.Errorf("requested = %+v", ev)
	}

	req.ConnID, req.RoEID, req.SignoffID = "", nil, nil
	if ev := approvalEvent(pgdb.ApprovalChangeRequested, req); ev.Source != events.SourceAgent || ev.Payload[events.PayloadRoEID] != nil {
		t.Errorf("agent request = %+v", ev)
	}

	req.Status, req.DecidedBy, req.DecisionNote = pgdb.ApprovalDenied, "alice", "not in scope"
	ev = approvalEvent(pgdb.ApprovalChangeDecided, req)
	if ev.Type != events.TypeApprovalDecided || ev.Source != events.SourceOperator || ev.Status != pgdb.ApprovalDenied ||
		ev.Payload[events.PayloadDecidedBy] != "alice" || ev.Payload[events.PayloadNote] != "not in scope" {
		t.Errorf("denied = %+v", ev)
	}
	sid := int64(12)
	req.Status, req.Assurance, req.DecisionSignoffID = pgdb.ApprovalApproved, pgdb.AssuranceSigned, &sid
	if ev := approvalEvent(pgdb.ApprovalChangeDecided, req); ev.Payload[events.PayloadAssurance] != pgdb.AssuranceSigned ||
		ev.Payload[events.PayloadDecisionSignoffID] != sid {
		t.Errorf("signed decision = %+v", ev)
	}
	req.Assurance, req.DecisionSignoffID = "", nil
	req.Status, req.DecidedBy = pgdb.ApprovalExpired, ""
	if ev := approvalEvent(pgdb.ApprovalChangeDecided, req); ev.Source != events.SourceSystem || ev.Status != pgdb.ApprovalExpired {
		t.Errorf("expired = %+v", ev)
	}

	bus := &recBus{}
	publisher(bus)(ev)
	publisher(nil)(ev)
	if len(bus.evs) != 1 {
		t.Errorf("published %d", len(bus.evs))
	}
}

func TestEnvDuration(t *testing.T) {
	for raw, want := range map[string]time.Duration{"": time.Minute, "90s": 90 * time.Second, "junk": time.Minute, "-5m": time.Minute} {
		t.Setenv("TEST_APPROVAL_TIMEOUT", raw)
		if got := envDuration("TEST_APPROVAL_TIMEOUT", time.Minute); got != want {
			t.Errorf("%q: %v, want %v", raw, got, want)
		}
	}
}

func TestApprovalDecisionRecordedEvent(t *testing.T) {
	ev := approvalEvent(pgdb.ApprovalChangeDecisionRecorded, pgdb.ApprovalRequest{ID: 9, EngagementID: 2, ToolName: "nmap",
		Status: pgdb.ApprovalPending, DecidedBy: "bob", Approvals: 1, RequiredApprovals: 2})
	if ev.Type != events.TypeApprovalDecisionRecorded || ev.Source != events.SourceOperator || ev.Payload["approvals"] != 1 ||
		ev.Payload["required_approvals"] != 2 || ev.Payload[events.PayloadDecidedBy] != "bob" || ev.Title != "bob decided approval request #9: 1 of 2 approvals" {
		t.Errorf("decision recorded = %+v", ev)
	}
}
