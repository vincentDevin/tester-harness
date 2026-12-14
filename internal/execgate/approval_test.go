package execgate

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"tester-harness/internal/config"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/sandbox"
)

// fakeGate is an in-memory approval queue. The point of the ApprovalGate
// interface is that this logic is testable without a database.
type fakeGate struct {
	mu        sync.Mutex
	next      int64
	reqs      map[int64]*pgdb.ApprovalRequest
	createErr error
	// decide, when set, answers a request the moment it is created — standing
	// in for an operator who is watching.
	decide func(id int64) (approved bool, note string)
}

func newFakeGate() *fakeGate {
	return &fakeGate{reqs: map[int64]*pgdb.ApprovalRequest{}}
}

func (f *fakeGate) Create(_ context.Context, in pgdb.CreateApprovalInput) (pgdb.ApprovalRequest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.createErr != nil {
		return pgdb.ApprovalRequest{}, f.createErr
	}
	f.next++
	req := &pgdb.ApprovalRequest{
		ID: f.next, EngagementID: in.EngagementID, ToolName: in.ToolName,
		Args: in.Args, Reason: in.Reason, Status: pgdb.ApprovalPending,
		RequestedAt: time.Now(), ExpiresAt: in.ExpiresAt,
	}
	f.reqs[req.ID] = req
	if f.decide != nil {
		approved, note := f.decide(req.ID)
		req.Status = pgdb.ApprovalDenied
		if approved {
			req.Status = pgdb.ApprovalApproved
		}
		req.DecisionNote = note
		req.DecidedBy = "operator"
	}
	return *req, nil
}

func (f *fakeGate) AwaitDecision(_ context.Context, id int64, _ time.Duration) (pgdb.ApprovalRequest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	req, ok := f.reqs[id]
	if !ok {
		return pgdb.ApprovalRequest{}, errors.New("no such request")
	}
	if req.Status == pgdb.ApprovalPending {
		// Nobody answered: the real store expires it.
		req.Status = pgdb.ApprovalExpired
	}
	return *req, nil
}

func (f *fakeGate) requests() []pgdb.ApprovalRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]pgdb.ApprovalRequest, 0, len(f.reqs))
	for _, r := range f.reqs {
		out = append(out, *r)
	}
	return out
}

// gatedScope requires approval for the pinger tool.
func gatedScope() sandbox.Scope {
	return sandbox.Scope{
		CIDRs:           []string{"10.0.0.0/8"},
		RequireApproval: &sandbox.ApprovalRules{Tools: []string{"pinger"}},
	}
}

func runGated(t *testing.T, e *Executor, sc sandbox.Scope) (isError bool, text string) {
	t.Helper()
	b := sandbox.NewBinding()
	b.Bind(7, "", "10.0.0.5", sc)
	ctx := sandbox.WithBinder(context.Background(), b)
	res, err := e.ExecuteTool(ctx, "pinger", map[string]interface{}{"target": "10.0.0.5"})
	if err != nil {
		t.Fatalf("ExecuteTool = error %v, want a result", err)
	}
	if !res.IsError {
		return false, ""
	}
	return true, res.Content[0].Text
}

func TestApprovedActionRuns(t *testing.T) {
	skipIfNoHostEcho(t)
	e, _ := newRejectExecutor(t, []config.ToolConfig{pingerTool(true)})
	gate := newFakeGate()
	gate.decide = func(int64) (bool, string) { return true, "" }
	e.SetApprovals(OperatorApproval{Gate: gate})

	if rejected, text := runGated(t, e, gatedScope()); rejected {
		t.Fatalf("an approved action was blocked: %s", text)
	}
	reqs := gate.requests()
	if len(reqs) != 1 {
		t.Fatalf("queue holds %d requests, want 1", len(reqs))
	}
	if reqs[0].Reason == "" {
		t.Error("the queued request carries no reason; an operator cannot answer it")
	}
	if reqs[0].EngagementID != 7 {
		t.Errorf("request attributed to engagement %d, want 7", reqs[0].EngagementID)
	}
}

func TestDeniedActionDoesNotRun(t *testing.T) {
	e, _ := newRejectExecutor(t, []config.ToolConfig{pingerTool(true)})
	gate := newFakeGate()
	gate.decide = func(int64) (bool, string) { return false, "production is frozen this week" }
	e.SetApprovals(OperatorApproval{Gate: gate})

	rejected, text := runGated(t, e, gatedScope())
	if !rejected {
		t.Fatal("a denied action executed")
	}
	if !strings.Contains(text, "DENIED") {
		t.Errorf("message %q does not say the action was denied", text)
	}
	if !strings.Contains(text, "production is frozen this week") {
		t.Error("the operator's stated reason was not passed back to the agent")
	}
	// The agent must not be invited to find another route to the same effect.
	if !strings.Contains(text, "Do not retry it or attempt the same effect by another route") {
		t.Error("a denial does not warn against working around it")
	}
}

// Silence is not consent. An unanswered gate must resolve as a refusal, never
// as a permission that arrives once nobody is watching.
func TestExpiredApprovalIsTreatedAsDenial(t *testing.T) {
	e, _ := newRejectExecutor(t, []config.ToolConfig{pingerTool(true)})
	gate := newFakeGate() // no decide func: nobody answers
	e.SetApprovals(OperatorApproval{Gate: gate})

	rejected, text := runGated(t, e, gatedScope())
	if !rejected {
		t.Fatal("an unanswered gate let the action run")
	}
	if !strings.Contains(text, "expired") || !strings.Contains(text, "did NOT execute") {
		t.Errorf("message %q does not report an expiry as a refusal", text)
	}
	if !strings.Contains(text, "Treat an unanswered gate as a refusal") {
		t.Error("the agent is not told how to interpret an expiry")
	}
}

// A gate that cannot ask must not answer yes on the operator's behalf.
func TestNoQueueConfiguredFailsClosed(t *testing.T) {
	e, _ := newRejectExecutor(t, []config.ToolConfig{pingerTool(true)})
	// Deliberately no SetApprovals.

	rejected, text := runGated(t, e, gatedScope())
	if !rejected {
		t.Fatal("an action requiring approval ran with no approval queue configured")
	}
	if !strings.Contains(text, "no approval queue is configured") {
		t.Errorf("message %q does not explain the deployment gap", text)
	}
	if !strings.Contains(text, "Refusing rather than proceeding unreviewed") {
		t.Error("the refusal does not state why it refused")
	}
}

// If the request cannot even be recorded, the action must not run: an approval
// nobody can see is not an approval.
func TestQueueFailureFailsClosed(t *testing.T) {
	e, _ := newRejectExecutor(t, []config.ToolConfig{pingerTool(true)})
	gate := newFakeGate()
	gate.createErr = errors.New("database is down")
	e.SetApprovals(OperatorApproval{Gate: gate})

	rejected, text := runGated(t, e, gatedScope())
	if !rejected {
		t.Fatal("an action ran after its approval request failed to record")
	}
	if !strings.Contains(text, "could not be recorded") {
		t.Errorf("message %q does not explain the failure", text)
	}
}

// An ungated action must not touch the queue at all — otherwise every tool call
// pays for a feature most engagements do not use.
func TestUngatedActionSkipsTheQueue(t *testing.T) {
	skipIfNoHostEcho(t)
	e, _ := newRejectExecutor(t, []config.ToolConfig{pingerTool(true)})
	gate := newFakeGate()
	e.SetApprovals(OperatorApproval{Gate: gate})

	sc := sandbox.Scope{CIDRs: []string{"10.0.0.0/8"}} // no approval clause
	if rejected, text := runGated(t, e, sc); rejected {
		t.Fatalf("an ungated action was blocked: %s", text)
	}
	if n := len(gate.requests()); n != 0 {
		t.Errorf("queue holds %d requests for an ungated action, want 0", n)
	}
}

// Queuing an action that was going to be refused anyway would train an operator
// to approve reflexively. A denial beats a gate.
func TestDeniedActionIsNotQueuedForApproval(t *testing.T) {
	e, _ := newRejectExecutor(t, []config.ToolConfig{pingerTool(true)})
	gate := newFakeGate()
	gate.decide = func(int64) (bool, string) { return true, "" }
	e.SetApprovals(OperatorApproval{Gate: gate})

	sc := sandbox.Scope{
		CIDRs:           []string{"10.0.0.0/8"},
		Deny:            &sandbox.Targets{CIDRs: []string{"10.0.0.5/32"}},
		RequireApproval: &sandbox.ApprovalRules{Tools: []string{"pinger"}},
	}
	rejected, text := runGated(t, e, sc)
	if !rejected {
		t.Fatal("an explicitly denied target ran because approval was granted")
	}
	if !strings.Contains(text, sandbox.RuleDenyTarget) {
		t.Errorf("message %q does not report the deny rule", text)
	}
	if n := len(gate.requests()); n != 0 {
		t.Errorf("a forbidden action was put in front of an operator (%d queued)", n)
	}
}

// The approval prompt must not become a place credentials get stored.
func TestQueuedArgsAreRedacted(t *testing.T) {
	e, _ := newRejectExecutor(t, []config.ToolConfig{pingerTool(true)})
	gate := newFakeGate()
	gate.decide = func(int64) (bool, string) { return true, "" }
	e.SetApprovals(OperatorApproval{Gate: gate})

	const secret = "hunter2-supersecret"
	b := sandbox.NewBinding()
	b.Bind(7, "", "10.0.0.5", gatedScope())
	ctx := sandbox.WithBinder(context.Background(), b)
	if _, err := e.ExecuteTool(ctx, "pinger", map[string]interface{}{
		"target": "10.0.0.5", "password": secret,
	}); err != nil {
		t.Fatalf("ExecuteTool = %v", err)
	}

	reqs := gate.requests()
	if len(reqs) != 1 {
		t.Fatalf("queue holds %d requests, want 1", len(reqs))
	}
	argv, _ := reqs[0].Args["argv"].([]string)
	joined := strings.Join(argv, " ")
	if strings.Contains(joined, secret) {
		t.Fatalf("the approval prompt stored a credential: %s", joined)
	}
	if !strings.Contains(joined, "10.0.0.5") {
		t.Errorf("redaction removed the target too, leaving nothing to review: %s", joined)
	}
}
