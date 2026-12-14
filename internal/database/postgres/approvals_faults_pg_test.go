package postgres

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"tester-harness/internal/attest"
	"tester-harness/internal/events"
)

func roeApprovalAudit(change string, req ApprovalRequest, _ *DeviationBudget) []events.ActivityEvent {
	return []events.ActivityEvent{{Type: events.TypeRoESigned, Source: events.SourceOperator, EngagementID: req.EngagementID, Title: change}}
}

type roeApprovalFixture struct {
	signoffFixture
	store   *Approvals
	signed  SignedRoE
	bobKey  string
	bobPriv ed25519.PrivateKey
}

// newRoeApprovalFixture signs an RoE whose approvals need two operators and
// whose deviation policy caps approved deviations.
func newRoeApprovalFixture(t *testing.T, name string) roeApprovalFixture {
	t.Helper()
	ctx := context.Background()
	f := roeApprovalFixture{signoffFixture: newSignoffFixture(t, name)}
	_, f.bobKey, f.bobPriv = f.enrol(t, "bob", 2)
	if _, err := f.roes.SaveDraft(ctx, f.eng.ID, json.RawMessage(`{"scope":{"hostnames":["app.example.com"]},
		"approvals":{"quorum":2,"applies_to":"all"},"deviation":{"max_approved":5}}`), "", "agent"); err != nil {
		t.Fatal(err)
	}
	var err error
	if f.signed, err = f.submit(mustSign(t, f.priv, f.prepare(t).Statement)); err != nil {
		t.Fatal(err)
	}
	f.store = NewApprovals(f.pool)
	f.store.SetAudit(roeApprovalAudit, nil)
	return f
}

// hold makes a pending request: under the signed RoE when roeID is set.
func (f roeApprovalFixture) hold(t *testing.T, roeID int64, deviation string, expires time.Time) ApprovalRequest {
	t.Helper()
	in := CreateApprovalInput{EngagementID: f.eng.ID, ToolName: "nmap", Reason: "held", Rule: "intercept_ask",
		Args: map[string]any{"argv": []string{"-sV", "app.example.com"}}, ExpiresAt: expires, Deviation: deviation}
	if roeID != 0 {
		in.RoEID, in.SignoffID = roeID, f.signed.Signoff.ID
	}
	req, err := f.store.Create(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func (f roeApprovalFixture) envelope(t *testing.T, id int64, op string, approved bool) attest.Envelope {
	t.Helper()
	keyID, priv := f.keyID, f.priv
	if op == "bob" {
		keyID, priv = f.bobKey, f.bobPriv
	}
	p, err := f.store.PrepareDecision(context.Background(), PrepareDecisionInput{ApprovalID: id, Operator: op, KeyID: keyID, Approved: approved})
	if err != nil {
		t.Fatal(err)
	}
	return mustSign(t, priv, p.Statement)
}

func TestRoeApprovalCreateFaults(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRoeApprovalFixture(t, "roe-approval-create")
	fs := withFaults(f.pool)

	t.Run("under a signed policy", func(t *testing.T) {
		got := failEachStatement(t, f.pool, fs, true, func(int) error {
			_, err := f.store.Create(ctx, CreateApprovalInput{EngagementID: f.eng.ID, ToolName: "nmap", Reason: "held",
				RoEID: f.signed.RoE.ID, SignoffID: f.signed.Signoff.ID, ExpiresAt: time.Now().Add(time.Minute)})
			return err
		})
		for _, k := range []string{stmtRow, stmtBegin, stmtCommit} {
			if got[k] == 0 {
				t.Errorf("failed %v, want a %s among them", got, k)
			}
		}
	})
	t.Run("reads", func(t *testing.T) {
		req := f.hold(t, f.signed.RoE.ID, "", time.Now().Add(time.Minute))
		got := failEachStatement(t, f.pool, fs, true, func(int) error {
			if _, err := f.store.Get(ctx, req.ID); err != nil {
				return err
			}
			_, err := f.store.List(ctx, ApprovalPending, f.eng.ID, 10)
			return err
		})
		if got[stmtRow] == 0 || got[stmtQuery+" read"] == 0 {
			t.Errorf("failed %v, want a row and a query read", got)
		}
	})
}

func TestRoeApprovalTypedDecisionFaults(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRoeApprovalFixture(t, "roe-approval-typed")
	reqs := make([]ApprovalRequest, 40)
	for i := range reqs {
		reqs[i] = f.hold(t, 0, "", time.Now().Add(time.Hour))
	}
	fs := withFaults(f.pool)

	got := failEachStatement(t, f.pool, fs, true, func(run int) error {
		_, err := f.store.Decide(ctx, reqs[run-1].ID, run%2 == 0, "op", "note")
		return err
	})
	for _, k := range []string{stmtRow, stmtBegin, stmtCommit} {
		if got[k] == 0 {
			t.Errorf("failed %v, want a %s among them", got, k)
		}
	}
}

func TestRoeApprovalSignedDecisionFaults(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRoeApprovalFixture(t, "roe-approval-signed")
	plain := f.hold(t, 0, "", time.Now().Add(time.Hour))
	plainEnv := f.envelope(t, plain.ID, "alice", true)
	deviant := f.hold(t, f.signed.RoE.ID, "tool", time.Now().Add(time.Hour))
	bobEnv := f.envelope(t, deviant.ID, "bob", true)
	aliceEnv := f.envelope(t, deviant.ID, "alice", true)
	fs := withFaults(f.pool)

	t.Run("one operator decides", func(t *testing.T) {
		failEachStatement(t, f.pool, fs, true, func(int) error {
			_, err := f.store.DecideSigned(ctx, plain.ID, plainEnv, time.Time{})
			return err
		})
	})
	t.Run("a quorum records a decision", func(t *testing.T) {
		got := failEachStatement(t, f.pool, fs, true, func(int) error {
			_, err := f.store.DecideSigned(ctx, deviant.ID, bobEnv, time.Time{})
			return err
		})
		if got[stmtRow] == 0 || got[stmtExec] == 0 {
			t.Errorf("failed %v, want a row and an exec", got)
		}
	})
	t.Run("the quorum approves a deviation", func(t *testing.T) {
		got := failEachStatement(t, f.pool, fs, true, func(int) error {
			_, err := f.store.DecideSigned(ctx, deviant.ID, aliceEnv, time.Time{})
			return err
		})
		if got[stmtRow] == 0 || got[stmtCommit] == 0 {
			t.Errorf("failed %v, want a row and a commit", got)
		}
		if req, err := f.store.Get(ctx, deviant.ID); err != nil || req.Status != ApprovalApproved || req.Approvals != 2 {
			t.Errorf("after the quorum = %+v, %v", req, err)
		}
	})
	t.Run("a denial", func(t *testing.T) {
		// A denial has no approvers to list, so a read fault on that query
		// does not fire and the run goes through: each run gets its own request.
		var held [40]ApprovalRequest
		var envs [40]attest.Envelope
		for i := range held {
			held[i] = f.hold(t, f.signed.RoE.ID, "", time.Now().Add(time.Hour))
			envs[i] = f.envelope(t, held[i].ID, "bob", false)
		}
		failEachStatement(t, f.pool, fs, true, func(run int) error {
			_, err := f.store.DecideSigned(ctx, held[run-1].ID, envs[run-1], time.Time{})
			return err
		})
	})
}

func TestRoeApprovalExpiryFaults(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRoeApprovalFixture(t, "roe-approval-expiry")
	late := f.hold(t, 0, "", time.Now().Add(-time.Minute))
	overdue := make([]ApprovalRequest, 40)
	for i := range overdue {
		overdue[i] = f.hold(t, 0, "", time.Now().Add(-time.Minute))
	}
	fs := withFaults(f.pool)

	t.Run("decide an overdue request", func(t *testing.T) {
		// A decision past the deadline expires the request and is refused.
		failEachStatement(t, f.pool, fs, true, func(run int) error {
			_, err := f.store.Decide(ctx, overdue[run-1].ID, true, "op", "")
			if errors.Is(err, ErrApprovalClosed) {
				return nil
			}
			return err
		})
	})

	t.Run("await an overdue request", func(t *testing.T) {
		got := failEachStatement(t, f.pool, fs, true, func(int) error {
			req, err := f.store.AwaitDecision(ctx, late.ID, time.Millisecond)
			if err == nil && req.Status != ApprovalExpired {
				t.Errorf("status = %s, want expired", req.Status)
			}
			return err
		})
		if got[stmtBegin] == 0 || got[stmtRow] == 0 {
			t.Errorf("failed %v, want a begin and a row", got)
		}
	})
	t.Run("expire overdue requests", func(t *testing.T) {
		f.hold(t, 0, "", time.Now().Add(-time.Minute))
		got := failEachStatement(t, f.pool, fs, true, func(int) error {
			n, err := f.store.ExpireOverdue(ctx)
			if err == nil && n == 0 {
				t.Errorf("expired %d, want some", n)
			}
			return err
		})
		if got[stmtBegin] == 0 || got[stmtQuery+" read"] == 0 || got[stmtCommit] == 0 {
			t.Errorf("failed %v, want a begin, a query read and a commit", got)
		}
	})
}

func TestRoeDeviationFaults(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRoeApprovalFixture(t, "roe-deviations")
	if _, err := f.pool.Exec(ctx, `INSERT INTO harness.approval_requests
		(engagement_id, tool_name, reason, status, decided_at, expires_at, roe_id, deviation)
		VALUES ($1, 'ssh', 'off script', 'approved', now(), now() + interval '1 hour', $2, 'tool')`,
		f.eng.ID, f.signed.RoE.ID); err != nil {
		t.Fatal(err)
	}
	dev := NewDeviations(f.pool)
	fs := withFaults(f.pool)

	var approved, listed int
	got := failEachStatement(t, f.pool, fs, true, func(int) error {
		n, p, err := dev.Budget(ctx, f.signed.RoE.ID)
		if err != nil {
			return err
		}
		if p.MaxApproved != 5 {
			t.Errorf("policy = %+v, want a cap of 5", p)
		}
		approved = n
		list, err := dev.ForEngagement(ctx, f.eng.ID)
		listed = len(list)
		return err
	})
	if approved != 1 || listed != 1 {
		t.Errorf("approved %d, listed %d; want 1 each", approved, listed)
	}
	if got[stmtRow] == 0 || got[stmtQuery+" read"] == 0 {
		t.Errorf("failed %v, want a row and a query read", got)
	}
}
