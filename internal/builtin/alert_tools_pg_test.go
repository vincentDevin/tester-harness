package builtin

import (
	"context"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/testkit/pgtest"
)

// operatorDecides plays the operator: it waits for the engagement's next
// pending approval, lets review look at it, and records a decision on it.
func operatorDecides(t *testing.T, approvals *pgdb.Approvals, engID int64, approve bool, review ...func(pgdb.ApprovalRequest)) <-chan pgdb.ApprovalRequest {
	t.Helper()
	out := make(chan pgdb.ApprovalRequest, 1)
	go func() {
		defer close(out)
		ctx := context.Background()
		for i := 0; i < 1000; i++ {
			reqs, err := approvals.List(ctx, pgdb.ApprovalPending, engID, 10)
			if err == nil && len(reqs) > 0 {
				for _, r := range review {
					r(reqs[0])
				}
				if _, err := approvals.Decide(ctx, reqs[0].ID, approve, "operator", ""); err == nil {
					out <- reqs[0]
				}
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	return out
}

func TestWebhookApprovalFlowAgainstPostgres(t *testing.T) {
	t.Parallel()
	dsn := pgtest.Acquire(t)
	ctx := context.Background()
	pool, err := pgdb.New(ctx, dsn, zap.NewNop())
	if err != nil {
		t.Fatalf("postgres.New: %v", err)
	}
	t.Cleanup(pool.Close)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "webhook-approval", Target: "app.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatalf("start engagement: %v", err)
	}
	approvals, store := pgdb.NewApprovals(pool), pgdb.NewAlertWebhooks(pool)
	tool := &alertWebhookTool{store: store, approvals: approvals, engagement: resolveEngagementID,
		timeout: 30 * time.Second, poll: 20 * time.Millisecond}
	agentCtx := boundCtx(eng.ID)

	// Denied add: the operator reads the full URL on the pending, disabled
	// target; the approval row never holds it; nothing is left behind.
	var pending *pgdb.AlertWebhook
	decided := operatorDecides(t, approvals, eng.ID, false, func(r pgdb.ApprovalRequest) {
		id, _ := r.Args["webhook_id"].(string)
		pending, _ = store.Get(ctx, id)
	})
	if res, _ := tool.handle(agentCtx, addArgs()); !res.IsError {
		t.Fatalf("denied add must be refused, got %+v", res)
	}
	req := <-decided
	if pending == nil || pending.URL != secretHook || pending.Enabled {
		t.Errorf("the operator must find the full URL on a disabled pending target, got %+v", pending)
	}
	if req.ToolName != "alert_webhooks" || strings.Contains(req.Reason, "SECRET") {
		t.Errorf("approval request = %+v", req)
	}
	for k, v := range req.Args {
		if s, ok := v.(string); ok && strings.Contains(s, "SECRET") {
			t.Errorf("stored approval arg %q holds the webhook credential", k)
		}
	}
	if hooks, _ := store.List(ctx); len(hooks) != 0 {
		t.Fatalf("denied add left %d webhook(s)", len(hooks))
	}

	// Approved add: stored with the real URL, shown masked to the agent.
	decided = operatorDecides(t, approvals, eng.ID, true)
	res, _ := tool.handle(agentCtx, addArgs())
	<-decided
	if res.IsError || strings.Contains(res.Content[0].Text, "SECRET") {
		t.Fatalf("approved add should succeed with a masked URL, got %+v", res)
	}
	hooks, err := store.List(ctx)
	if err != nil || len(hooks) != 1 || hooks[0].URL != secretHook || !hooks[0].Enabled {
		t.Fatalf("approved add should leave one enabled target with the full URL, got %v (%v)", hooks, err)
	}

	// Approved delete removes it.
	decided = operatorDecides(t, approvals, eng.ID, true)
	if res, _ := tool.handle(agentCtx, map[string]interface{}{"action": "delete", "id": hooks[0].ID}); res.IsError {
		t.Fatalf("approved delete failed: %+v", res)
	}
	<-decided
	if hooks, _ := store.List(ctx); len(hooks) != 0 {
		t.Fatalf("approved delete left %d webhook(s)", len(hooks))
	}
}
