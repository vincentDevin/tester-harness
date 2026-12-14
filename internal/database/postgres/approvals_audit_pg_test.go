package postgres

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"tester-harness/internal/events"
)

type approvalLog struct {
	mu      sync.Mutex
	changes []string
}

// audit records each change and returns an event for the store to write.
func (l *approvalLog) audit(change string, req ApprovalRequest, _ *DeviationBudget) []events.ActivityEvent {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.changes = append(l.changes, change+":"+req.Status)
	return []events.ActivityEvent{{Type: events.TypeApprovalDecided, Source: events.SourceOperator, EngagementID: req.EngagementID}}
}

func (l *approvalLog) got() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.changes...)
}

func TestApprovalContextAndObserver(t *testing.T) {
	t.Parallel()
	store, eng := seedApprovalEngagement(t, "approval-audit")
	ctx := context.Background()
	log := &approvalLog{}
	store.SetAudit(log.audit, nil)

	req, err := store.Create(ctx, CreateApprovalInput{
		EngagementID: eng.ID, ToolName: "sqlmap", Reason: "intercept rule asked",
		Rule: " intercept_ask ", ConnID: "conn-9", ExpiresAt: time.Now().Add(time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}
	if req.Rule != "intercept_ask" || req.ConnID != "conn-9" || req.RoEID != nil || req.SignoffID != nil {
		t.Errorf("created = %+v", req)
	}
	if _, err := store.Decide(ctx, req.ID, true, "alice", "go"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Decide(ctx, req.ID, false, "bob", "too late"); !errors.Is(err, ErrApprovalClosed) {
		t.Errorf("second decision = %v, want ErrApprovalClosed", err)
	}
	if got := log.got(); len(got) != 2 || got[0] != "requested:pending" || got[1] != "decided:approved" {
		t.Errorf("observed %v, want one request and one decision", got)
	}
}

func TestApprovalPastItsDeadlineExpiresOnce(t *testing.T) {
	t.Parallel()
	store, eng := seedApprovalEngagement(t, "approval-late")
	ctx := context.Background()
	log := &approvalLog{}
	store.SetAudit(log.audit, nil)
	create := func() ApprovalRequest {
		t.Helper()
		req, err := store.Create(ctx, CreateApprovalInput{EngagementID: eng.ID, ToolName: "exec", Reason: "r", ExpiresAt: time.Now().Add(time.Minute)})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.pool.Exec(ctx, `UPDATE harness.approval_requests SET expires_at = now() - interval '1 second' WHERE id = $1`, req.ID); err != nil {
			t.Fatal(err)
		}
		return req
	}

	// A decision after the deadline is refused and the request expires.
	late := create()
	if _, err := store.Decide(ctx, late.ID, true, "alice", ""); !errors.Is(err, ErrApprovalClosed) {
		t.Fatalf("late decision = %v, want ErrApprovalClosed", err)
	}
	if got, _ := store.Get(ctx, late.ID); got.Status != ApprovalExpired {
		t.Errorf("late request status = %s, want expired", got.Status)
	}

	// The waiting gate expires an overdue request exactly once.
	waited := create()
	if got, err := store.AwaitDecision(ctx, waited.ID, time.Millisecond); err != nil || got.Status != ApprovalExpired {
		t.Fatalf("AwaitDecision = %+v, %v", got, err)
	}

	// The sweep expires the rest and reports each once.
	create()
	create()
	if n, err := store.ExpireOverdue(ctx); err != nil || n != 2 {
		t.Fatalf("ExpireOverdue = %d, %v", n, err)
	}
	want := []string{
		"requested:pending", "decided:expired",
		"requested:pending", "decided:expired",
		"requested:pending", "requested:pending", "decided:expired", "decided:expired",
	}
	if got := log.got(); len(got) != len(want) {
		t.Fatalf("observed %v, want %v", got, want)
	} else {
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("observed %v, want %v", got, want)
			}
		}
	}
}

func TestApprovalRecordsTheRoEInForce(t *testing.T) {
	t.Parallel()
	f := newSignoffFixture(t, "approval-roe")
	ctx := context.Background()
	out, err := f.submit(mustSign(t, f.priv, f.prepare(t).Statement))
	if err != nil {
		t.Fatal(err)
	}
	store := NewApprovals(f.pool)
	req, err := store.Create(ctx, CreateApprovalInput{
		EngagementID: f.eng.ID, ToolName: "exec", Reason: "r", ExpiresAt: time.Now().Add(time.Minute),
		RoEID: out.RoE.ID, SignoffID: out.Signoff.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if req.RoEID == nil || *req.RoEID != out.RoE.ID || req.SignoffID == nil || *req.SignoffID != out.Signoff.ID {
		t.Errorf("request names RoE %v / signoff %v", req.RoEID, req.SignoffID)
	}
}

func TestApprovalTimeoutSetting(t *testing.T) {
	t.Parallel()
	var nilStore *Approvals
	if nilStore.Timeout() != DefaultApprovalTimeout {
		t.Error("nil store has no default timeout")
	}
	nilStore.SetTimeout(time.Second)
	nilStore.SetAudit(nil, nil)
	s := &Approvals{}
	s.SetTimeout(-time.Second)
	if s.Timeout() != DefaultApprovalTimeout {
		t.Error("a non-positive timeout was kept")
	}
	s.SetTimeout(90 * time.Second)
	if s.Timeout() != 90*time.Second {
		t.Errorf("Timeout = %v", s.Timeout())
	}
}
