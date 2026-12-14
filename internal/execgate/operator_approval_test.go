package execgate

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
)

// scriptedGate answers Create/AwaitDecision from fixed values.
type scriptedGate struct {
	createErr error
	awaitErr  error
	decided   pgdb.ApprovalRequest
	created   []pgdb.CreateApprovalInput
	waitDL    time.Duration
}

func (g *scriptedGate) Create(_ context.Context, in pgdb.CreateApprovalInput) (pgdb.ApprovalRequest, error) {
	if g.createErr != nil {
		return pgdb.ApprovalRequest{}, g.createErr
	}
	g.created = append(g.created, in)
	return pgdb.ApprovalRequest{ID: 41, EngagementID: in.EngagementID, ToolName: in.ToolName}, nil
}

func (g *scriptedGate) AwaitDecision(ctx context.Context, _ int64, _ time.Duration) (pgdb.ApprovalRequest, error) {
	if dl, ok := ctx.Deadline(); ok {
		g.waitDL = time.Until(dl)
	}
	if g.awaitErr != nil {
		return pgdb.ApprovalRequest{}, g.awaitErr
	}
	return g.decided, nil
}

func TestNewOperatorApprovalNilStoreHasNoGate(t *testing.T) {
	t.Parallel()
	a := NewOperatorApproval(nil)
	if a.Gate != nil {
		t.Fatal("a nil store must leave the gate nil, not a typed-nil interface")
	}
	if ok, why := a.Request(context.Background(), 1, "exec", "", nil, "r"); ok || why != "no approval queue is configured" {
		t.Fatalf("Request = %v, %q", ok, why)
	}
	if got := NewOperatorApproval(&pgdb.Approvals{}); got.Gate == nil {
		t.Fatal("a real store must be wired as the gate")
	}
}

func TestOperatorApprovalRequest(t *testing.T) {
	t.Parallel()
	args := map[string]any{"argv": []string{"nmap", "192.0.2.1"}}
	cases := []struct {
		name    string
		gate    *scriptedGate
		engID   int64
		want    bool
		wantMsg string
	}{
		{"no engagement", &scriptedGate{}, 0, false, "no engagement is bound"},
		{"negative engagement", &scriptedGate{}, -1, false, "no engagement is bound"},
		{"enqueue fails", &scriptedGate{createErr: errors.New("db down")}, 5, false, "could not be recorded (db down)"},
		{"wait fails", &scriptedGate{awaitErr: errors.New("conn reset")}, 5, false, "approval request #41 could not be resolved (conn reset)"},
		{"approved", &scriptedGate{decided: pgdb.ApprovalRequest{ID: 41, Status: pgdb.ApprovalApproved}}, 5, true, ""},
		{"denied with note", &scriptedGate{decided: pgdb.ApprovalRequest{ID: 41, Status: pgdb.ApprovalDenied, DecisionNote: "out of window"}}, 5, false, "the operator denied approval request #41 (out of window)"},
		{"denied without note", &scriptedGate{decided: pgdb.ApprovalRequest{ID: 41, Status: pgdb.ApprovalDenied}}, 5, false, "the operator denied approval request #41"},
		{"expired", &scriptedGate{decided: pgdb.ApprovalRequest{ID: 41, Status: pgdb.ApprovalExpired}}, 5, false, "request #41 expired unanswered"},
		{"still pending", &scriptedGate{decided: pgdb.ApprovalRequest{ID: 41, Status: pgdb.ApprovalPending}}, 5, false, "expired unanswered"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := OperatorApproval{Gate: tc.gate}
			ok, msg := a.Request(context.Background(), tc.engID, "exec", "", args, "needs a human")
			if ok != tc.want {
				t.Fatalf("approved = %v (%q), want %v", ok, msg, tc.want)
			}
			if tc.want {
				if msg != "" {
					t.Fatalf("approval carries refusal text %q", msg)
				}
				return
			}
			if !strings.Contains(msg, tc.wantMsg) {
				t.Fatalf("msg = %q, want it to contain %q", msg, tc.wantMsg)
			}
			if strings.HasSuffix(tc.wantMsg, "denied approval request #41") && strings.Contains(msg, "(") {
				t.Fatalf("empty note rendered a parenthetical: %q", msg)
			}
		})
	}
}

func TestOperatorApprovalEnqueuesWhatWasAsked(t *testing.T) {
	t.Parallel()
	g := &scriptedGate{decided: pgdb.ApprovalRequest{ID: 41, Status: pgdb.ApprovalApproved}}
	args := map[string]any{"argv": []string{"id"}}

	before := time.Now()
	if ok, _ := (OperatorApproval{Gate: g}).Request(context.Background(), 9, "exec", "", args, "why"); !ok {
		t.Fatal("not approved")
	}
	in := g.created[0]
	if in.EngagementID != 9 || in.ToolName != "exec" || in.Reason != "why" || in.Args["argv"] == nil {
		t.Fatalf("enqueued %+v", in)
	}
	// Defaults: five minute expiry, and a wait that outlives it by ten seconds.
	if d := in.ExpiresAt.Sub(before); d < pgdb.DefaultApprovalTimeout-time.Second || d > pgdb.DefaultApprovalTimeout+time.Minute {
		t.Fatalf("default expiry = %v", d)
	}
	if g.waitDL < pgdb.DefaultApprovalTimeout || g.waitDL > pgdb.DefaultApprovalTimeout+10*time.Second {
		t.Fatalf("wait deadline = %v", g.waitDL)
	}

	g = &scriptedGate{decided: pgdb.ApprovalRequest{ID: 41, Status: pgdb.ApprovalApproved}}
	(OperatorApproval{Gate: g, Timeout: 2 * time.Minute, Poll: time.Millisecond}).Request(context.Background(), 9, "exec", "", args, "why")
	if d := time.Until(g.created[0].ExpiresAt); d > 2*time.Minute || d < time.Minute {
		t.Fatalf("custom expiry = %v", d)
	}
	if g.waitDL > 2*time.Minute+10*time.Second {
		t.Fatalf("custom wait deadline = %v", g.waitDL)
	}
}

func TestHoldRecordsRuleSessionAndRoE(t *testing.T) {
	t.Parallel()
	g := &scriptedGate{decided: pgdb.ApprovalRequest{ID: 41, Status: pgdb.ApprovalApproved}}
	// On the MCP wire the connection is the session's binder.
	conn := &mcp.Connection{ID: "conn-1"}
	sandbox.BindTo(conn, 5, "", "app.example.com", sandbox.EngagementState{RoE: sandbox.RoERef{RoEID: 3, SignoffID: 8}})
	ctx := mcp.WithConnection(context.Background(), conn)
	o := OperatorApproval{Gate: g}.Hold(ctx, ApprovalAsk{EngagementID: 5, Tool: "exec", Rule: RuleTargetSwitch, Reason: "r"})
	if !o.Approved() || o.Refusal() != "" || len(g.created) != 1 {
		t.Fatalf("outcome = %+v", o)
	}
	in := g.created[0]
	if in.Rule != RuleTargetSwitch || in.ConnID != "conn-1" || in.RoEID != 3 || in.SignoffID != 8 {
		t.Errorf("created = %+v", in)
	}
}

// A caller that cannot wait for the decision learns the request as soon as
// it is recorded.
func TestHoldTellsTheCallerWhatItHeld(t *testing.T) {
	t.Parallel()
	g := &scriptedGate{decided: pgdb.ApprovalRequest{ID: 41, Status: pgdb.ApprovalDenied}}
	var held []pgdb.ApprovalRequest
	ctx := WithApprovalHeld(context.Background(), func(req pgdb.ApprovalRequest) { held = append(held, req) })
	if o := (OperatorApproval{Gate: g}).Hold(ctx, ApprovalAsk{EngagementID: 5, Tool: "tmux-send", Reason: "r"}); o.Approved() {
		t.Fatalf("outcome = %+v", o)
	}
	if len(held) != 1 || held[0].ID != 41 || held[0].ToolName != "tmux-send" {
		t.Errorf("held = %+v", held)
	}
	if in := g.created[0]; in.ForOperator {
		t.Errorf("an agent's call was held as an operator's: %+v", in)
	}
	OperatorApproval{Gate: g}.Hold(WithRequester(ctx, 9), ApprovalAsk{EngagementID: 5, Tool: "tmux-send", Reason: "r"})
	if in := g.created[1]; !in.ForOperator || in.RequestedByOperatorID != 9 {
		t.Errorf("an operator's call = %+v", in)
	}
}

func TestOutcomeRefusals(t *testing.T) {
	t.Parallel()
	for kind, want := range map[OutcomeKind]string{
		OutcomeNoQueue:      "no approval queue",
		OutcomeNoEngagement: "no engagement is bound",
		OutcomeNotRecorded:  "could not be recorded",
		OutcomeUnresolved:   "could not be resolved",
		OutcomeDenied:       "denied approval request #7 (not today)",
		OutcomeExpired:      "expired unanswered",
	} {
		o := ApprovalOutcome{Kind: kind, Request: pgdb.ApprovalRequest{ID: 7, DecisionNote: "not today"}, Err: errors.New("boom")}
		if o.Approved() || !strings.Contains(o.Refusal(), want) {
			t.Errorf("kind %d: refusal %q, want %q", kind, o.Refusal(), want)
		}
	}
}
