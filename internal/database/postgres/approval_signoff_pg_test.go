package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"testing"
	"time"

	"tester-harness/internal/attest"
)

type approvalSignFixture struct {
	signoffFixture
	store *Approvals
}

func newApprovalSignFixture(t *testing.T) approvalSignFixture {
	t.Helper()
	f := approvalSignFixture{signoffFixture: newSignoffFixture(t, "approval-sign")}
	f.store = NewApprovals(f.pool)
	return f
}

func (f approvalSignFixture) held(t *testing.T) ApprovalRequest {
	t.Helper()
	req, err := f.store.Create(context.Background(), CreateApprovalInput{
		EngagementID: f.eng.ID, ToolName: "sqlmap", Reason: "an ask rule matched", Rule: "intercept_ask",
		Args: map[string]any{"argv": []string{"-u", "https://app.example.com/?id=1", "--batch"}}, ExpiresAt: time.Now().Add(time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func (f approvalSignFixture) statement(t *testing.T, id int64, approved bool) attest.Statement {
	t.Helper()
	p, err := f.store.PrepareDecision(context.Background(), PrepareDecisionInput{
		ApprovalID: id, Operator: "alice", KeyID: f.keyID, Approved: approved, Note: "reviewed the target list",
	})
	if err != nil {
		t.Fatalf("PrepareDecision: %v", err)
	}
	return p.Statement
}

func TestApprovalSignedDecision(t *testing.T) {
	t.Parallel()
	f := newApprovalSignFixture(t)
	ctx := context.Background()
	log := &approvalLog{}
	f.store.SetAudit(log.audit, nil)

	for _, approved := range []bool{true, false} {
		req := f.held(t)
		decided, err := f.store.DecideSigned(ctx, req.ID, mustSign(t, f.priv, f.statement(t, req.ID, approved)), time.Time{})
		if err != nil {
			t.Fatalf("DecideSigned(%v): %v", approved, err)
		}
		want := ApprovalDenied
		if approved {
			want = ApprovalApproved
		}
		if decided.Status != want || decided.DecidedBy != "alice" || decided.DecisionNote != "reviewed the target list" ||
			decided.DecisionSignoffID == nil || decided.Assurance != AssuranceSigned {
			t.Errorf("signed decision = %+v", decided)
		}
		v := verifyOK(t, NewSignoffs(f.pool), *decided.DecisionSignoffID)
		if !v.Valid || v.Kind != SignoffKindApproval {
			t.Errorf("replay of the signed decision = %v", v.Failed())
		}
	}
	if got := log.got(); len(got) != 4 || got[1] != "decided:approved" || got[3] != "decided:denied" {
		t.Errorf("observed %v", got)
	}

	typed := f.held(t)
	if d, err := f.store.Decide(ctx, typed.ID, true, "op", ""); err != nil || d.Assurance != AssuranceAttested || d.DecisionSignoffID != nil {
		t.Errorf("typed decision = %+v, %v", d, err)
	}
	if got, _ := f.store.Get(ctx, f.held(t).ID); got.Assurance != "" {
		t.Errorf("a pending request has assurance %q", got.Assurance)
	}
}

func TestApprovalSignedDecisionRefusals(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		env  func(*testing.T, approvalSignFixture, ApprovalRequest) attest.Envelope
		want error
	}{
		"another request's statement": {func(t *testing.T, f approvalSignFixture, _ ApprovalRequest) attest.Envelope {
			return mustSign(t, f.priv, f.statement(t, f.held(t).ID, true))
		}, ErrSignoffStale},
		"arguments changed after signing": {func(t *testing.T, f approvalSignFixture, req ApprovalRequest) attest.Envelope {
			env := mustSign(t, f.priv, f.statement(t, req.ID, true))
			f.exec(t, `UPDATE harness.approval_requests SET args = '{"argv":["--os-shell"]}' WHERE id = $1`, req.ID)
			return env
		}, ErrSignoffStale},
		"a decision word that is not approve or deny": {func(t *testing.T, f approvalSignFixture, req ApprovalRequest) attest.Envelope {
			s := f.statement(t, req.ID, true)
			var sub ApprovalSubject
			_ = json.Unmarshal(s.Subject, &sub)
			sub.Decision = "maybe"
			s.Subject, _ = json.Marshal(sub)
			return mustSign(t, f.priv, s)
		}, ErrSignoffRefused},
		"an RoE statement": {func(t *testing.T, f approvalSignFixture, req ApprovalRequest) attest.Envelope {
			s := f.statement(t, req.ID, true)
			s.Kind = SignoffKindRoE
			return mustSign(t, f.priv, s)
		}, ErrSignoffRefused},
		"an unknown key": {func(t *testing.T, f approvalSignFixture, req ApprovalRequest) attest.Envelope {
			other, otherID := testSignerKey(9)
			s := f.statement(t, req.ID, true)
			s.KeyID = otherID
			return mustSign(t, other, s)
		}, ErrSignoffRefused},
		"not base64": {func(t *testing.T, f approvalSignFixture, req ApprovalRequest) attest.Envelope {
			env := mustSign(t, f.priv, f.statement(t, req.ID, true))
			env.Payload = "%%%"
			return env
		}, ErrSignoffRefused},
		"already decided": {func(t *testing.T, f approvalSignFixture, req ApprovalRequest) attest.Envelope {
			env := mustSign(t, f.priv, f.statement(t, req.ID, true))
			if _, err := f.store.Decide(context.Background(), req.ID, false, "op", ""); err != nil {
				t.Fatal(err)
			}
			return env
		}, ErrApprovalClosed},
		"past its deadline": {func(t *testing.T, f approvalSignFixture, req ApprovalRequest) attest.Envelope {
			env := mustSign(t, f.priv, f.statement(t, req.ID, true))
			f.exec(t, `UPDATE harness.approval_requests SET expires_at = now() - interval '1 second' WHERE id = $1`, req.ID)
			return env
		}, ErrApprovalClosed},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newApprovalSignFixture(t)
			req := f.held(t)
			_, err := f.store.DecideSigned(context.Background(), req.ID, tc.env(t, f, req), time.Now())
			if !errors.Is(err, tc.want) {
				t.Fatalf("DecideSigned = %v, want %v", err, tc.want)
			}
			if got, _ := f.store.Get(context.Background(), req.ID); got.DecisionSignoffID != nil {
				t.Error("a refused signature decided the request")
			}
		})
	}
}

func TestApprovalSignedDecisionReplayTamper(t *testing.T) {
	t.Parallel()
	for name, sql := range map[string]string{
		"the decision flipped": `UPDATE harness.approval_requests SET status = 'denied' WHERE decision_signoff_id = $1`,
		"the arguments edited": `UPDATE harness.approval_requests SET args = '{"argv":["--os-shell"]}' WHERE decision_signoff_id = $1`,
		"the link removed":     `UPDATE harness.approval_requests SET decision_signoff_id = NULL WHERE decision_signoff_id = $1`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newApprovalSignFixture(t)
			req := f.held(t)
			decided, err := f.store.DecideSigned(context.Background(), req.ID, mustSign(t, f.priv, f.statement(t, req.ID, true)), time.Now())
			if err != nil {
				t.Fatal(err)
			}
			f.exec(t, sql, *decided.DecisionSignoffID)
			if v := verifyOK(t, NewSignoffs(f.pool), *decided.DecisionSignoffID); !slices.Equal(v.Failed(), []string{CheckSubject}) {
				t.Errorf("failed checks = %v, want [subject]", v.Failed())
			}
		})
	}
}

func TestApprovalPrepareDecisionRefusals(t *testing.T) {
	t.Parallel()
	f := newApprovalSignFixture(t)
	ctx := context.Background()
	if _, err := f.store.PrepareDecision(ctx, PrepareDecisionInput{ApprovalID: 999999, Operator: "alice", KeyID: f.keyID}); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown request = %v", err)
	}
	req := f.held(t)
	if _, err := f.store.PrepareDecision(ctx, PrepareDecisionInput{ApprovalID: req.ID, Operator: "bob", KeyID: f.keyID}); !errors.Is(err, ErrSignoffRefused) {
		t.Errorf("another operator's key = %v", err)
	}
	p, err := f.store.PrepareDecision(ctx, PrepareDecisionInput{ApprovalID: req.ID, Operator: "alice", KeyID: f.keyID})
	if err != nil || p.Statement.Attestation != "deny approval request #"+strconv.FormatInt(req.ID, 10) {
		t.Errorf("default attestation = %q, %v", p.Statement.Attestation, err)
	}
	if _, err := f.store.Decide(ctx, req.ID, true, "op", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.PrepareDecision(ctx, PrepareDecisionInput{ApprovalID: req.ID, Operator: "alice", KeyID: f.keyID}); !errors.Is(err, ErrApprovalClosed) {
		t.Errorf("decided request = %v", err)
	}
	var nilStore *Approvals
	if _, err := nilStore.PrepareDecision(ctx, PrepareDecisionInput{}); err == nil {
		t.Error("nil store prepared")
	}
	if _, err := nilStore.DecideSigned(ctx, 1, attest.Envelope{}, time.Time{}); err == nil {
		t.Error("nil store decided")
	}
	if _, err := f.store.DecideSigned(ctx, 999999, mustSign(t, f.priv, p.Statement), time.Time{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown request = %v", err)
	}
}
