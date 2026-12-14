package execgate

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"tester-harness/internal/config"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/sandbox"
)

// timedGate is a gate that carries its own timeout, as the store does.
type timedGate struct {
	*scriptedGate
	d time.Duration
}

func (g timedGate) Timeout() time.Duration { return g.d }

func TestOperatorApprovalTimeoutResolution(t *testing.T) {
	t.Parallel()
	gate := timedGate{&scriptedGate{}, 2 * time.Minute}
	for name, tc := range map[string]struct {
		a    OperatorApproval
		want time.Duration
	}{
		"field wins":          {OperatorApproval{Gate: gate, Timeout: time.Minute}, time.Minute},
		"gate's own":          {OperatorApproval{Gate: gate}, 2 * time.Minute},
		"gate without one":    {OperatorApproval{Gate: &scriptedGate{}}, pgdb.DefaultApprovalTimeout},
		"gate with none set":  {OperatorApproval{Gate: timedGate{&scriptedGate{}, 0}}, pgdb.DefaultApprovalTimeout},
		"nil store's default": {NewOperatorApproval(nil), pgdb.DefaultApprovalTimeout},
	} {
		if got := tc.a.timeout(); got != tc.want {
			t.Errorf("%s: timeout = %v, want %v", name, got, tc.want)
		}
	}
}

func TestApprovalTimeoutFromContext(t *testing.T) {
	t.Parallel()
	a := OperatorApproval{Timeout: time.Minute}
	if got := a.timeoutFor(WithApprovalTimeout(context.Background(), 4*time.Hour)); got != 4*time.Hour {
		t.Errorf("an unattended run's wait = %v, want 4h", got)
	}
	if got := a.timeoutFor(WithApprovalTimeout(context.Background(), 0)); got != time.Minute {
		t.Errorf("a zero wait on the context = %v, want the gate's own minute", got)
	}
	if got := a.timeoutFor(context.Background()); got != time.Minute {
		t.Errorf("no wait on the context = %v, want the gate's own minute", got)
	}
	out := OperatorApproval{}.Hold(WithApprovalTimeout(context.Background(), 4*time.Hour), ApprovalAsk{})
	if out.Kind != OutcomeNoQueue || out.Timeout != 4*time.Hour {
		t.Errorf("Hold without a queue = %v after %v, want no queue, reported against the context's 4h", out.Kind, out.Timeout)
	}
}

func approvalCtx(engID int64) context.Context {
	b := sandbox.NewBinding()
	if engID > 0 {
		b.Bind(engID, "", "", sandbox.Scope{})
	}
	return sandbox.WithBinder(context.Background(), b)
}

func TestAwaitApprovalRefusals(t *testing.T) {
	t.Parallel()
	e, _ := newRejectExecutor(t, nil)

	ok, text := e.awaitApproval(approvalCtx(3), "exec", []string{"id"}, sandbox.Decision{Reason: "high risk"})
	if ok || !strings.Contains(text, "no approval queue is configured") || !strings.Contains(text, "high risk") {
		t.Fatalf("no queue: %v %q", ok, text)
	}

	e.SetApprovals(OperatorApproval{Gate: newFakeGate()})
	ok, text = e.awaitApproval(approvalCtx(0), "exec", []string{"id"}, sandbox.Decision{Reason: "high risk"})
	if ok || !strings.Contains(text, "no engagement is bound") || !strings.Contains(text, "start_engagement") {
		t.Fatalf("no engagement: %v %q", ok, text)
	}
}

func TestAwaitApprovalWaitFailures(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"cancelled run", context.Canceled, "still pending when this run ended"},
		{"deadline", fmt.Errorf("poll: %w", context.DeadlineExceeded), "still pending when this run ended"},
		{"store error", errors.New("connection reset"), "could not be resolved (connection reset)"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e, _ := newRejectExecutor(t, nil)
			e.SetApprovals(OperatorApproval{Gate: &scriptedGate{awaitErr: tc.err}})
			ok, text := e.awaitApproval(approvalCtx(3), "exec", []string{"id"}, sandbox.Decision{Reason: "r"})
			if ok || !strings.Contains(text, tc.want) || !strings.Contains(text, "did not execute") {
				t.Fatalf("got %v %q", ok, text)
			}
		})
	}
}

func TestAwaitApprovalUsesConfiguredTimeout(t *testing.T) {
	t.Parallel()
	e, _ := newRejectExecutor(t, nil)
	g := &scriptedGate{decided: pgdb.ApprovalRequest{ID: 41, Status: pgdb.ApprovalExpired}}
	e.SetApprovals(OperatorApproval{Gate: g, Timeout: 90 * time.Second})

	ok, text := e.awaitApproval(approvalCtx(3), "exec", []string{"id"}, sandbox.Decision{Reason: "r"})
	if ok || !strings.Contains(text, "expired after 1m30s") || !strings.Contains(text, "unanswered gate as a refusal") {
		t.Fatalf("got %v %q", ok, text)
	}
	if d := time.Until(g.created[0].ExpiresAt); d > 90*time.Second || d < time.Minute {
		t.Fatalf("request expiry = %v", d)
	}
	if g.waitDL > 100*time.Second {
		t.Fatalf("wait deadline = %v", g.waitDL)
	}
}

func TestAwaitApprovalDeniedWithoutNote(t *testing.T) {
	t.Parallel()
	e, _ := newRejectExecutor(t, nil)
	e.SetApprovals(OperatorApproval{Gate: &scriptedGate{decided: pgdb.ApprovalRequest{ID: 41, Status: pgdb.ApprovalDenied}}})
	ok, text := e.awaitApproval(approvalCtx(3), "exec", []string{"id"}, sandbox.Decision{Reason: "r"})
	if ok || !strings.Contains(text, "DENIED") || strings.Contains(text, "Reason given") {
		t.Fatalf("got %v %q", ok, text)
	}
}

func TestAwaitApprovalApprovedLogsDecider(t *testing.T) {
	t.Parallel()
	e, logs := newRejectExecutor(t, nil)
	e.SetApprovals(OperatorApproval{Gate: &scriptedGate{decided: pgdb.ApprovalRequest{ID: 41, Status: pgdb.ApprovalApproved, DecidedBy: "op-1"}}})
	if ok, text := e.awaitApproval(approvalCtx(3), "exec", []string{"id"}, sandbox.Decision{Reason: "r"}); !ok || text != "" {
		t.Fatalf("got %v %q", ok, text)
	}
	found := false
	for _, l := range logs.FilterMessage("Operator approved gated action").All() {
		found = found || l.ContextMap()["decided_by"] == "op-1"
	}
	if !found {
		t.Fatal("approval not audited with the deciding operator")
	}
}

func TestGateCommandApprovalFlow(t *testing.T) {
	t.Parallel()
	scope := sandbox.Scope{RequireApproval: &sandbox.ApprovalRules{Tools: []string{"exec"}}}

	e, _ := newRejectExecutor(t, nil)
	if res := e.gateCommand(boundCtx(7, scope), "exec", "id"); res == nil || !res.IsError ||
		!strings.Contains(res.Content[0].Text, "no approval queue") {
		t.Fatalf("no queue: %+v", res)
	}

	gate := newFakeGate()
	gate.decide = func(int64) (bool, string) { return false, "frozen" }
	e.SetApprovals(OperatorApproval{Gate: gate})
	if res := e.gateCommand(boundCtx(7, scope), "exec", "id"); res == nil || !res.IsError ||
		!strings.Contains(res.Content[0].Text, "DENIED") || !strings.Contains(res.Content[0].Text, "frozen") {
		t.Fatalf("denied: %+v", res)
	}

	gate.decide = func(int64) (bool, string) { return true, "" }
	if res := e.gateCommand(boundCtx(7, scope), "exec", "id"); res != nil {
		t.Fatalf("approved command still blocked: %s", res.Content[0].Text)
	}
	if reqs := gate.requests(); len(reqs) != 2 || reqs[0].ToolName != "exec" {
		t.Fatalf("queue = %+v", reqs)
	}
}

func TestGateCommandRefusesWithoutEngagementOrWhenQueueIsDown(t *testing.T) {
	t.Parallel()
	e, _ := newRejectExecutor(t, []config.ToolConfig{pingerTool(true)})
	var rules []string
	e.SetRejectionObserver(func(_ context.Context, _, rule string, _ []string, _ string) { rules = append(rules, rule) })
	e.SetRequireEngagement(true)

	res := e.gateCommand(context.Background(), "exec", "id")
	if res == nil || !res.IsError || !strings.Contains(res.Content[0].Text, "needs an engagement") {
		t.Fatalf("unbound exec: %+v", res)
	}
	if len(rules) != 1 || rules[0] != RuleNoEngagement {
		t.Fatalf("rules = %v", rules)
	}

	e.SetApprovals(OperatorApproval{Gate: &scriptedGate{createErr: errors.New("db down")}})
	scope := sandbox.Scope{RequireApproval: &sandbox.ApprovalRules{HighRisk: true}}
	if res := e.gateCommand(boundCtx(7, scope), "exec", "id"); res == nil || !strings.Contains(res.Content[0].Text, "could not be recorded (db down)") {
		t.Fatalf("queue down: %+v", res)
	}
}

func TestExecuteToolApprovalFlow(t *testing.T) {
	skipIfNoHostEcho(t)
	e, _ := newRejectExecutor(t, []config.ToolConfig{pingerTool(true)})
	gate := newFakeGate()
	e.SetApprovals(OperatorApproval{Gate: gate})

	gate.decide = func(int64) (bool, string) { return false, "" }
	if rejected, text := runGated(t, e, gatedScope()); !rejected || !strings.Contains(text, "DENIED") {
		t.Fatalf("denied: %v %q", rejected, text)
	}
	gate.decide = func(int64) (bool, string) { return true, "" }
	if rejected, text := runGated(t, e, gatedScope()); rejected {
		t.Fatalf("approved but refused: %q", text)
	}
}
