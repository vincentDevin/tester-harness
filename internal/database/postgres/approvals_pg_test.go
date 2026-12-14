package postgres

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"
)

func seedApprovalEngagement(t *testing.T, name string) (*Approvals, Engagement) {
	t.Helper()
	pool := newTestPool(t)
	eng := NewEngagements(pool)
	eng.SetTargets(NewTargets(pool))
	e, err := eng.Start(context.Background(), Engagement{
		Name: name, Target: name + ".example.com", Scope: []byte(`{}`),
	})
	if err != nil {
		t.Fatalf("Start engagement: %v", err)
	}
	return NewApprovals(pool), e
}

func TestApprovalLifecycle(t *testing.T) {
	t.Parallel()
	store, eng := seedApprovalEngagement(t, "b3-lifecycle")
	ctx := context.Background()

	req, err := store.Create(ctx, CreateApprovalInput{
		EngagementID: eng.ID,
		ToolName:     "metasploit",
		Args:         map[string]any{"argv": []string{"-x", "exploit"}},
		Reason:       "metasploit is classified high risk",
		ExpiresAt:    time.Now().Add(5 * time.Minute),
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if !req.Pending() {
		t.Fatalf("new request status = %q, want pending", req.Status)
	}
	if req.DecidedAt != nil {
		t.Error("a new request claims to have been decided")
	}

	decided, err := store.Decide(ctx, req.ID, true, "alice", "lab only, go ahead")
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}
	if decided.Status != ApprovalApproved || decided.DecidedBy != "alice" {
		t.Fatalf("decision = %+v, want approved by alice", decided)
	}
	if decided.DecidedAt == nil {
		t.Error("an approved request has no decided_at; the audit trail is incomplete")
	}
	if decided.DecisionNote != "lab only, go ahead" {
		t.Errorf("note = %q, want the operator's words", decided.DecisionNote)
	}

	// Reading it back must show the decision, not the pending state.
	got, err := store.Get(ctx, req.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.Status != ApprovalApproved {
		t.Errorf("stored status = %q, want approved", got.Status)
	}
}

// A prompt an operator cannot answer responsibly must not be creatable.
func TestApprovalCreateValidation(t *testing.T) {
	t.Parallel()
	store, eng := seedApprovalEngagement(t, "b3-validation")
	ctx := context.Background()
	base := CreateApprovalInput{
		EngagementID: eng.ID, ToolName: "sqlmap",
		Reason: "high risk", ExpiresAt: time.Now().Add(time.Minute),
	}

	noReason := base
	noReason.Reason = ""
	if _, err := store.Create(ctx, noReason); err == nil {
		t.Error("created a prompt with no stated cause")
	}
	noExpiry := base
	noExpiry.ExpiresAt = time.Time{}
	if _, err := store.Create(ctx, noExpiry); err == nil {
		t.Error("created a request that would pend forever")
	}
	noEngagement := base
	noEngagement.EngagementID = 0
	if _, err := store.Create(ctx, noEngagement); err == nil {
		t.Error("created a request with no engagement to attribute it to")
	}
	noTool := base
	noTool.ToolName = ""
	if _, err := store.Create(ctx, noTool); err == nil {
		t.Error("created a request naming no tool")
	}
}

// Two operators answering at once must not both succeed: the agent acts on one
// decision, and a silently overwritten answer is an action nobody sanctioned.
func TestConcurrentDecisionsHaveOneWinner(t *testing.T) {
	t.Parallel()
	store, eng := seedApprovalEngagement(t, "b3-race")
	ctx := context.Background()

	req, err := store.Create(ctx, CreateApprovalInput{
		EngagementID: eng.ID, ToolName: "hydra", Reason: "credential attack",
		ExpiresAt: time.Now().Add(5 * time.Minute),
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	const racers = 8
	var wg sync.WaitGroup
	var mu sync.Mutex
	var wins int
	var losses int

	for i := 0; i < racers; i++ {
		wg.Add(1)
		approve := i%2 == 0
		go func() {
			defer wg.Done()
			_, err := store.Decide(ctx, req.ID, approve, "operator", "")
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				wins++
			} else {
				losses++
				if !strings.Contains(err.Error(), "already") {
					t.Errorf("losing writer got %v, want an 'already decided' error", err)
				}
			}
		}()
	}
	wg.Wait()

	if wins != 1 {
		t.Fatalf("%d writers succeeded, want exactly 1", wins)
	}
	if losses != racers-1 {
		t.Errorf("%d writers were rejected, want %d", losses, racers-1)
	}

	// And a later decision on a settled request still fails.
	if _, err := store.Decide(ctx, req.ID, true, "latecomer", ""); err == nil {
		t.Error("a settled request accepted a second decision")
	}
}

// Expiry is a denial, not a lapse into permission.
func TestExpiryResolvesAsRefusal(t *testing.T) {
	t.Parallel()
	store, eng := seedApprovalEngagement(t, "b3-expiry")
	ctx := context.Background()

	req, err := store.Create(ctx, CreateApprovalInput{
		EngagementID: eng.ID, ToolName: "msfvenom", Reason: "payload generation",
		ExpiresAt: time.Now().Add(-time.Second), // already overdue
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	n, err := store.ExpireOverdue(ctx)
	if err != nil {
		t.Fatalf("ExpireOverdue: %v", err)
	}
	if n != 1 {
		t.Fatalf("expired %d requests, want 1", n)
	}
	got, err := store.Get(ctx, req.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.Status != ApprovalExpired {
		t.Fatalf("status = %q, want expired", got.Status)
	}
	// An expired request must not then be approvable — the agent has already
	// been told no and moved on.
	if _, err := store.Decide(ctx, req.ID, true, "latecomer", ""); err == nil {
		t.Error("an expired request was approved after the fact")
	}
}

// AwaitDecision is what the executor blocks on.
func TestAwaitDecisionReturnsOnAnswerAndOnExpiry(t *testing.T) {
	t.Parallel()
	store, eng := seedApprovalEngagement(t, "b3-await")
	ctx := context.Background()

	answered, err := store.Create(ctx, CreateApprovalInput{
		EngagementID: eng.ID, ToolName: "sqlmap", Reason: "high risk",
		ExpiresAt: time.Now().Add(time.Minute),
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	go func() {
		time.Sleep(50 * time.Millisecond)
		if _, derr := store.Decide(context.Background(), answered.ID, true, "alice", ""); derr != nil {
			t.Errorf("Decide: %v", derr)
		}
	}()
	got, err := store.AwaitDecision(ctx, answered.ID, 10*time.Millisecond)
	if err != nil {
		t.Fatalf("AwaitDecision: %v", err)
	}
	if got.Status != ApprovalApproved {
		t.Fatalf("awaited status = %q, want approved", got.Status)
	}

	// A request nobody answers resolves as expired rather than blocking
	// forever.
	overdue, err := store.Create(ctx, CreateApprovalInput{
		EngagementID: eng.ID, ToolName: "hydra", Reason: "high risk",
		ExpiresAt: time.Now().Add(30 * time.Millisecond),
	})
	if err != nil {
		t.Fatalf("Create overdue: %v", err)
	}
	got, err = store.AwaitDecision(ctx, overdue.ID, 10*time.Millisecond)
	if err != nil {
		t.Fatalf("AwaitDecision(overdue): %v", err)
	}
	if got.Status != ApprovalExpired {
		t.Fatalf("unanswered request resolved as %q, want expired", got.Status)
	}

	// A caller that gives up leaves the request visible for the operator.
	pending, err := store.Create(ctx, CreateApprovalInput{
		EngagementID: eng.ID, ToolName: "john", Reason: "high risk",
		ExpiresAt: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("Create pending: %v", err)
	}
	shortCtx, cancel := context.WithTimeout(ctx, 40*time.Millisecond)
	defer cancel()
	if _, err := store.AwaitDecision(shortCtx, pending.ID, 10*time.Millisecond); err == nil {
		t.Error("AwaitDecision returned success after its context ended")
	}
	still, err := store.Get(ctx, pending.ID)
	if err != nil {
		t.Fatalf("Get pending: %v", err)
	}
	if !still.Pending() {
		t.Errorf("an abandoned wait changed the request to %q; the operator can no longer see it", still.Status)
	}
}

func TestListApprovalsFilters(t *testing.T) {
	t.Parallel()
	store, eng := seedApprovalEngagement(t, "b3-list")
	ctx := context.Background()

	for _, tool := range []string{"sqlmap", "hydra", "msfvenom"} {
		if _, err := store.Create(ctx, CreateApprovalInput{
			EngagementID: eng.ID, ToolName: tool, Reason: "high risk",
			ExpiresAt: time.Now().Add(time.Hour),
		}); err != nil {
			t.Fatalf("Create %s: %v", tool, err)
		}
	}
	all, err := store.List(ctx, "", 0, 0)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(all) != 3 {
		t.Fatalf("got %d requests, want 3", len(all))
	}
	// Newest first.
	if all[0].ToolName != "msfvenom" {
		t.Errorf("first = %s, want the newest (msfvenom)", all[0].ToolName)
	}

	if _, err := store.Decide(ctx, all[0].ID, false, "alice", "no"); err != nil {
		t.Fatalf("Decide: %v", err)
	}
	pending, err := store.List(ctx, ApprovalPending, eng.ID, 0)
	if err != nil {
		t.Fatalf("List(pending): %v", err)
	}
	if len(pending) != 2 {
		t.Fatalf("pending = %d, want 2", len(pending))
	}
	other, err := store.List(ctx, "", eng.ID+9999, 0)
	if err != nil {
		t.Fatalf("List(other engagement): %v", err)
	}
	if other == nil || len(other) != 0 {
		t.Errorf("another engagement's queue returned %v, want empty", other)
	}
}

func TestDisableScheduledJobsForEngagement(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool := newTestPool(t)
	engs := NewEngagements(pool)
	engs.SetTargets(NewTargets(pool))
	a, err := engs.Start(ctx, Engagement{Name: "a", Target: "a.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	b, err := engs.Start(ctx, Engagement{Name: "b", Target: "b.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	jobs := NewScheduledJobs(pool)
	mk := func(eng *int64, enabled bool) int64 {
		j, err := jobs.Create(ctx, ScheduledJob{Name: "j", Kind: JobKindDiscovery, Cron: "@every 1h",
			Spec: []byte(`{}`), EngagementID: eng, Enabled: enabled})
		if err != nil {
			t.Fatal(err)
		}
		return j.ID
	}
	a1, a2, aOff, b1 := mk(&a.ID, true), mk(&a.ID, true), mk(&a.ID, false), mk(&b.ID, true)

	n, err := jobs.DisableForEngagement(ctx, a.ID)
	if err != nil || n != 2 {
		t.Fatalf("DisableForEngagement = %d, %v; want 2 enabled jobs disabled", n, err)
	}
	for id, want := range map[int64]bool{a1: false, a2: false, aOff: false, b1: true} {
		j, err := jobs.Get(ctx, id)
		if err != nil || j.Enabled != want {
			t.Errorf("job %d enabled = %v (%v), want %v", id, j.Enabled, err, want)
		}
	}
}
