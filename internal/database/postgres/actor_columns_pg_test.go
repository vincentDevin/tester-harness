package postgres

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/google/uuid"

	"tester-harness/internal/toolapi"
)

// Two client keys acting in one engagement are told apart in every table
// that records an action.
func TestActorsAreToldApart(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, engID := evidenceEngagement(t)
	keys := NewAPIKeys(pool)
	for _, k := range []string{"ka", "kb"} {
		if err := keys.Insert(ctx, APIKeyInsert{ID: k, Name: "agent-" + k, KeyPrefix: "th_" + k, KeyHash: "h-" + k}); err != nil {
			t.Fatal(err)
		}
	}
	str := func(q string, args ...any) string {
		t.Helper()
		var s string
		if err := pool.QueryRow(ctx, q, args...).Scan(&s); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return s
	}

	// Tool executions.
	execs := NewToolExecutions(pool)
	for _, k := range []string{"ka", "kb"} {
		if err := execs.SaveToolExecution(ctx, &toolapi.ToolExecution{ID: "x-" + k, ToolName: "nmap", Status: "running",
			StartTime: time.Now(), ConnID: "conn-" + k, APIKeyID: k, EngagementID: engID}); err != nil {
			t.Fatal(err)
		}
	}
	// The terminal save does not rewrite who ran it.
	if err := execs.SaveToolExecution(ctx, &toolapi.ToolExecution{ID: "x-ka", ToolName: "nmap", Status: "completed", StartTime: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if got := str(`SELECT conn_id || '/' || api_key_id || '/' || engagement_id FROM harness.tool_executions WHERE id = 'x-ka'`); got != "conn-ka/ka/"+itoa(engID) {
		t.Errorf("tool execution a = %s", got)
	}
	if got := str(`SELECT api_key_id FROM harness.tool_executions WHERE id = 'x-kb'`); got != "kb" {
		t.Errorf("tool execution b = %s", got)
	}

	// Findings: the first to record one is kept.
	engs := NewEngagements(pool)
	target := uuid.NullUUID{UUID: uuid.MustParse(str(`SELECT target_id::text FROM harness.engagements WHERE id = $1`, engID)), Valid: true}
	rec := func(fp, conn, key string) int64 {
		r, err := engs.RecordFindingOutcome(ctx, RecordFindingInput{EngagementID: engID, TargetID: target, Title: fp, Severity: "LOW",
			Fingerprint: fp, RecordedByConn: conn, RecordedByKey: key})
		if err != nil {
			t.Fatal(err)
		}
		return r.ID
	}
	fa, fb := rec("fp-a", "conn-ka", "ka"), rec("fp-b", "conn-kb", "kb")
	rec("fp-a", "conn-kb", "kb")
	if got := str(`SELECT recorded_by_conn || '/' || recorded_by_key FROM harness.vulnerabilities WHERE id = $1`, fa); got != "conn-ka/ka" {
		t.Errorf("finding a = %s", got)
	}
	if got := str(`SELECT recorded_by_key FROM harness.vulnerabilities WHERE id = $1`, fb); got != "kb" {
		t.Errorf("finding b = %s", got)
	}

	// Approvals and checkpoints.
	approvals := NewApprovals(pool)
	req, err := approvals.Create(ctx, CreateApprovalInput{EngagementID: engID, ToolName: "sqlmap", Reason: "r", ExpiresAt: time.Now().Add(time.Minute),
		ConnID: "conn-kb", APIKeyID: "kb"})
	if err != nil {
		t.Fatal(err)
	}
	if got := str(`SELECT api_key_id FROM harness.approval_requests WHERE id = $1`, req.ID); got != "kb" {
		t.Errorf("approval = %s", got)
	}
	if _, err := approvals.Decide(ctx, req.ID, true, "alice", ""); err != nil {
		t.Fatal(err)
	}
	cp, err := NewCheckpoints(pool).Open(ctx, OpenCheckpointInput{EngagementID: engID, ConnID: "conn-ka", APIKeyID: "ka", Title: "t", Question: "q?"})
	if err != nil {
		t.Fatal(err)
	}
	if got := str(`SELECT api_key_id FROM harness.operator_checkpoints WHERE id = $1`, cp.ID); got != "ka" {
		t.Errorf("checkpoint = %s", got)
	}

	// Exploit attempts and payloads name the agent, and the operator who
	// approved them.
	att, err := NewExploitAttempts(pool).Record(ctx, RecordAttemptInput{EngagementID: engID, TargetAsset: "app.example.com", Technique: "T1190",
		Mode: AttemptModeDryRun, Outcome: OutcomePlanned, ApprovalRequestID: &req.ID, AgentID: "kb"})
	if err != nil {
		t.Fatal(err)
	}
	if att.AgentID != "kb" || att.Operator != "alice" {
		t.Errorf("attempt agent %q operator %q", att.AgentID, att.Operator)
	}
	pay, err := NewPayloadArtifacts(pool).Record(ctx, RecordPayloadInput{EngagementID: engID, TargetAsset: "app.example.com", Payload: "p",
		Format: "raw", Status: PayloadPlanned, ApprovalRequestID: &req.ID})
	if err != nil {
		t.Fatal(err)
	}
	if pay.Operator != "alice" {
		t.Errorf("payload operator %q", pay.Operator)
	}
	plain, err := NewExploitAttempts(pool).Record(ctx, RecordAttemptInput{EngagementID: engID, TargetAsset: "app.example.com", Technique: "T1190",
		Mode: AttemptModeDryRun, Outcome: OutcomePlanned})
	if err != nil || plain.Operator != "" || plain.AgentID != "" {
		t.Errorf("an unapproved attempt by the admin token = %+v, %v", plain, err)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func TestAgentsBreakdown(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, engID := evidenceEngagement(t)
	keys, sessions, execs := NewAPIKeys(pool), NewMCPSessions(pool), NewToolExecutions(pool)
	for _, k := range []string{"ka", "kb"} {
		if err := keys.Insert(ctx, APIKeyInsert{ID: k, Name: "agent-" + k, KeyPrefix: "th_" + k, KeyHash: "h-" + k}); err != nil {
			t.Fatal(err)
		}
		if err := sessions.Insert(ctx, MCPSessionInsert{ID: "conn-" + k, Transport: "streamable-http", APIKeyID: k}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := keys.Declare(ctx, "ka", APIKeyDeclaration{AgentModel: "model-x", PromptVersion: "v1"}); err != nil {
		t.Fatal(err)
	}
	call := func(id, conn, key string) {
		if err := execs.SaveToolExecution(ctx, &toolapi.ToolExecution{ID: id, ToolName: "nmap", Status: "completed",
			StartTime: time.Now(), ConnID: conn, APIKeyID: key, EngagementID: engID}); err != nil {
			t.Fatal(err)
		}
	}
	call("a1", "conn-ka", "ka")
	call("a2", "conn-ka", "ka")
	call("b1", "conn-kb", "kb")
	call("admin1", "conn-admin", "")
	if err := NewActivityEvents(pool).Insert(ctx, ActivityEventInsert{EventType: "scope_violation", Source: "mcp_external",
		ConnID: "conn-kb", EngagementID: engID}); err != nil {
		t.Fatal(err)
	}
	if _, err := NewExploitAttempts(pool).Record(ctx, RecordAttemptInput{EngagementID: engID, TargetAsset: "app.example.com",
		Technique: "T1190", Mode: AttemptModeDryRun, Outcome: OutcomePlanned, AgentID: "kb"}); err != nil {
		t.Fatal(err)
	}

	engs := NewEngagements(pool)
	got, err := engs.Agents(ctx, engID)
	if err != nil || len(got) != 3 {
		t.Fatalf("agents = %+v, %v", got, err)
	}
	a, b, rest := got[0], got[1], got[2]
	if a.KeyID != "ka" || a.KeyName != "agent-ka" || a.AgentModel != "model-x" || a.ToolCalls != 2 || a.Sessions != 1 || a.FirstSeen == nil {
		t.Errorf("agent a = %+v", a)
	}
	if b.KeyID != "kb" || b.ToolCalls != 1 || b.Refusals != 1 || b.Attempts != 1 {
		t.Errorf("agent b = %+v", b)
	}
	if rest.KeyID != "" || rest.ToolCalls != 1 {
		t.Errorf("the unattributable share = %+v", rest)
	}
	var nilEngs *Engagements
	if _, err := nilEngs.Agents(ctx, engID); err == nil {
		t.Error("nil store")
	}
}
