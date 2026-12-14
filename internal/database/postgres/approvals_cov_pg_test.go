package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestApprovalsNilReceiver(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	if NewApprovals(nil) != nil {
		t.Error("NewApprovals(nil) must return a nil store")
	}
	var a *Approvals
	errs := map[string]error{}
	_, errs["Create"] = a.Create(ctx, CreateApprovalInput{})
	_, errs["Get"] = a.Get(ctx, 1)
	_, errs["List"] = a.List(ctx, "", 0, 0)
	_, errs["Decide"] = a.Decide(ctx, 1, true, "", "")
	_, errs["Await"] = a.AwaitDecision(ctx, 1, 0)
	for name, err := range errs {
		if err == nil || !strings.Contains(err.Error(), "not configured") {
			t.Errorf("%s = %v, want not-configured error", name, err)
		}
	}
	if n, err := a.ExpireOverdue(ctx); n != 0 || err != nil {
		t.Errorf("nil ExpireOverdue = %d, %v, want 0 nil", n, err)
	}
}

func TestApprovalsCreateValidation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewApprovals(newTestPool(t))
	exp := time.Now().Add(time.Hour)
	cases := []struct {
		name string
		in   CreateApprovalInput
		want string
	}{
		{"no engagement", CreateApprovalInput{ToolName: "t", Reason: "r", ExpiresAt: exp}, "engagement_id is required"},
		{"blank tool", CreateApprovalInput{EngagementID: 1, ToolName: " ", Reason: "r", ExpiresAt: exp}, "tool_name is required"},
		{"blank reason", CreateApprovalInput{EngagementID: 1, ToolName: "t", Reason: " ", ExpiresAt: exp}, "reason is required"},
		{"no expiry", CreateApprovalInput{EngagementID: 1, ToolName: "t", Reason: "r"}, "expires_at is required"},
		{"unknown engagement", CreateApprovalInput{EngagementID: 987654, ToolName: "t", Reason: "r", ExpiresAt: exp}, "create approval request"},
	}
	for _, c := range cases {
		if _, err := store.Create(ctx, c.in); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: Create = %v, want %q", c.name, err, c.want)
		}
	}
	if _, err := store.Get(ctx, 987654); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get(unknown) = %v, want ErrNotFound", err)
	}
	if _, err := store.Decide(ctx, 987654, true, "op", ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("Decide(unknown) = %v, want ErrNotFound", err)
	}
}

func TestApprovalsLifecycleListAndExpiry(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	engs, _, pool := newEngagementsStore(t)
	store := NewApprovals(pool)
	eng, err := engs.Start(ctx, Engagement{Name: "ap", Target: "host.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	eng2, err := engs.Start(ctx, Engagement{Name: "ap2", Target: "other.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(time.Hour)

	a, err := store.Create(ctx, CreateApprovalInput{EngagementID: eng.ID, ToolName: "sqlmap", Args: map[string]any{"url": "https://example.com"}, Reason: "intrusive", ExpiresAt: future})
	if err != nil {
		t.Fatal(err)
	}
	if !a.Pending() || a.Args["url"] != "https://example.com" || a.DecidedAt != nil || a.DecidedBy != "" {
		t.Fatalf("created = %+v", a)
	}
	b, _ := store.Create(ctx, CreateApprovalInput{EngagementID: eng.ID, ToolName: "hydra", Reason: "bruteforce", ExpiresAt: future})
	c, _ := store.Create(ctx, CreateApprovalInput{EngagementID: eng2.ID, ToolName: "nmap", Reason: "scan", ExpiresAt: future})
	stale, err := store.Create(ctx, CreateApprovalInput{EngagementID: eng.ID, ToolName: "old", Reason: "r", ExpiresAt: time.Now().Add(-time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	if b.Args == nil || len(b.Args) != 0 {
		t.Errorf("nil args must persist as empty object, got %#v", b.Args)
	}

	denied, err := store.Decide(ctx, b.ID, false, "operator", "too risky")
	if err != nil || denied.Status != ApprovalDenied || denied.DecidedBy != "operator" || denied.DecisionNote != "too risky" || denied.DecidedAt == nil {
		t.Fatalf("deny = %+v, %v", denied, err)
	}
	approved, err := store.Decide(ctx, a.ID, true, "", "")
	if err != nil || approved.Status != ApprovalApproved || approved.DecidedBy != "" || approved.DecisionNote != "" {
		t.Fatalf("approve = %+v, %v", approved, err)
	}
	if _, err := store.Decide(ctx, a.ID, false, "x", ""); err == nil || !strings.Contains(err.Error(), "already approved") {
		t.Errorf("second decision = %v, want already approved", err)
	}

	n, err := store.ExpireOverdue(ctx)
	if err != nil || n != 1 {
		t.Fatalf("ExpireOverdue = %d, %v, want 1", n, err)
	}
	if g, _ := store.Get(ctx, stale.ID); g.Status != ApprovalExpired {
		t.Errorf("stale status = %s", g.Status)
	}
	if _, err := store.Decide(ctx, stale.ID, true, "", ""); err == nil || !strings.Contains(err.Error(), "already expired") {
		t.Errorf("decide expired = %v", err)
	}
	if n, _ := store.ExpireOverdue(ctx); n != 0 {
		t.Errorf("second ExpireOverdue = %d, want 0", n)
	}

	all, err := store.List(ctx, "", 0, 0)
	if err != nil || len(all) != 4 {
		t.Fatalf("List(all) = %d, %v", len(all), err)
	}
	if pend, _ := store.List(ctx, " pending ", 0, 0); len(pend) != 1 || pend[0].ID != c.ID {
		t.Errorf("pending = %+v", pend)
	}
	if byEng, _ := store.List(ctx, "", eng.ID, 0); len(byEng) != 3 {
		t.Errorf("by engagement = %d, want 3", len(byEng))
	}
	if both, _ := store.List(ctx, ApprovalDenied, eng.ID, 5); len(both) != 1 || both[0].ID != b.ID {
		t.Errorf("status+engagement = %+v", both)
	}
	if lim, _ := store.List(ctx, "", 0, 2); len(lim) != 2 {
		t.Errorf("limit = %d, want 2", len(lim))
	}
}

func TestApprovalsAwaitDecision(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	engs, _, pool := newEngagementsStore(t)
	store := NewApprovals(pool)
	eng, err := engs.Start(ctx, Engagement{Name: "aw", Target: "host.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	mk := func(exp time.Time) ApprovalRequest {
		t.Helper()
		r, err := store.Create(ctx, CreateApprovalInput{EngagementID: eng.ID, ToolName: "t", Reason: "r", ExpiresAt: exp})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}

	if _, err := store.AwaitDecision(ctx, 987654, time.Millisecond); !errors.Is(err, ErrNotFound) {
		t.Errorf("await unknown = %v, want ErrNotFound", err)
	}

	// Already decided: returned immediately.
	done := mk(time.Now().Add(time.Hour))
	if _, err := store.Decide(ctx, done.ID, true, "op", ""); err != nil {
		t.Fatal(err)
	}
	got, err := store.AwaitDecision(ctx, done.ID, 0)
	if err != nil || got.Status != ApprovalApproved {
		t.Errorf("await decided = %+v, %v", got, err)
	}

	// Past its deadline while pending: flips to expired and reports it.
	late := mk(time.Now().Add(-time.Second))
	got, err = store.AwaitDecision(ctx, late.ID, time.Millisecond)
	if err != nil || got.Status != ApprovalExpired {
		t.Fatalf("await expired = %+v, %v", got, err)
	}
	if g, _ := store.Get(ctx, late.ID); g.Status != ApprovalExpired {
		t.Errorf("stored status = %s, want expired", g.Status)
	}

	// A decision arriving while polling ends the wait.
	live := mk(time.Now().Add(time.Hour))
	go func() { _, _ = store.Decide(ctx, live.ID, false, "op", "no") }()
	got, err = store.AwaitDecision(ctx, live.ID, time.Millisecond)
	if err != nil || got.Status != ApprovalDenied {
		t.Errorf("await live = %+v, %v", got, err)
	}

	// Cancellation while still pending.
	pending := mk(time.Now().Add(time.Hour))
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := store.AwaitDecision(cctx, pending.ID, time.Hour); !errors.Is(err, context.Canceled) {
		t.Errorf("await cancelled = %v, want context.Canceled", err)
	}
}

func TestApprovalsClosedPool(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewApprovals(closedPoolForStoreCov(t))
	errs := map[string]error{}
	_, errs["Create"] = store.Create(ctx, CreateApprovalInput{EngagementID: 1, ToolName: "t", Reason: "r", ExpiresAt: time.Now()})
	_, errs["Get"] = store.Get(ctx, 1)
	_, errs["List"] = store.List(ctx, "", 0, 0)
	_, errs["Decide"] = store.Decide(ctx, 1, true, "", "")
	_, errs["Expire"] = store.ExpireOverdue(ctx)
	_, errs["Await"] = store.AwaitDecision(ctx, 1, time.Millisecond)
	for name, err := range errs {
		if err == nil || errors.Is(err, ErrNotFound) {
			t.Errorf("%s on closed pool = %v, want a wrapped query error", name, err)
		}
	}
}
