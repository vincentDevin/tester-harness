package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"tester-harness/internal/events"
	"testing"
	"time"

	"tester-harness/internal/roe"
)

// signWithApprovals drafts the fixture's RoE with an approvals clause and
// signs it as alice; it returns the signed version.
func (f signoffFixture) signWithApprovals(t *testing.T, clause string) (SignedRoE, error) {
	t.Helper()
	if _, err := f.roes.SaveDraft(context.Background(), f.eng.ID, json.RawMessage(`{"scope":{"hostnames":["app.example.com"]},"approvals":`+clause+`}`), "", "agent"); err != nil {
		t.Fatal(err)
	}
	return f.submit(mustSign(t, f.priv, f.prepare(t).Statement))
}

func TestApprovalSeparationOfDuties(t *testing.T) {
	t.Parallel()
	f := newSignoffFixture(t, "sod")
	ctx := context.Background()

	// A strict clause needs eligible operators besides the signer, and a signature.
	if _, err := f.signWithApprovals(t, `{"separation_of_duties":true}`); !errors.Is(err, roe.ErrInvalid) || !strings.Contains(err.Error(), "besides the signer, and 0") {
		t.Fatalf("separation of duties with only the signer enrolled = %v", err)
	}
	if _, err := f.roes.Sign(ctx, SignRoEInput{EngagementID: f.eng.ID, SignedBy: "op", Attestation: "typed"}); !errors.Is(err, roe.ErrInvalid) ||
		!strings.Contains(err.Error(), "needs the rules signed") {
		t.Errorf("a typed sign-off of a strict clause = %v", err)
	}
	bob, bobKey, bobPriv := f.enrol(t, "bob", 2)
	signed, err := f.signWithApprovals(t, `{"separation_of_duties":true}`)
	if err != nil {
		t.Fatalf("separation of duties with bob enrolled: %v", err)
	}

	store := NewApprovals(f.pool)
	hold := func(tool string) ApprovalRequest {
		t.Helper()
		req, err := store.Create(ctx, CreateApprovalInput{EngagementID: f.eng.ID, ToolName: tool, Reason: "held", RoEID: signed.RoE.ID,
			SignoffID: signed.Signoff.ID, ExpiresAt: time.Now().Add(time.Minute)})
		if err != nil {
			t.Fatal(err)
		}
		return req
	}
	risky, plain := hold("metasploit"), hold("nmap")
	if risky.ExcludedOperatorID == nil || *risky.ExcludedOperatorID != f.op.ID || risky.RequiredApprovals != 1 || !risky.Strict() {
		t.Errorf("high-risk request = %+v, want alice excluded", risky)
	}
	if plain.ExcludedOperatorID != nil || plain.Strict() {
		t.Errorf("a call the policy does not cover = %+v", plain)
	}
	if _, err := store.Decide(ctx, risky.ID, true, "alice", ""); !errors.Is(err, ErrSignoffRefused) {
		t.Errorf("a typed decision under separation of duties = %v", err)
	}
	// The refusal holds when the read that shows the request is strict fails.
	faults := withFaults(f.pool)
	faults.arm(1, false)
	_, err = store.Decide(ctx, risky.ID, true, "alice", "")
	faults.disarm()
	if !errors.Is(err, errFault) {
		t.Errorf("a typed decision whose read fails = %v, want the read's error", err)
	}
	if got, _ := store.Get(ctx, risky.ID); !got.Pending() {
		t.Errorf("a typed decision whose read failed left the request %s", got.Status)
	}
	decision := func(id int64, who string, keyID string, priv []byte) error {
		t.Helper()
		p, err := store.PrepareDecision(ctx, PrepareDecisionInput{ApprovalID: id, Operator: who, KeyID: keyID, Approved: true})
		if err != nil {
			t.Fatalf("PrepareDecision: %v", err)
		}
		_, err = store.DecideSigned(ctx, id, mustSign(t, priv, p.Statement), time.Time{})
		return err
	}
	if err := decision(risky.ID, "alice", f.keyID, f.priv); !errors.Is(err, ErrSignoffRefused) || !strings.Contains(err.Error(), "another operator") {
		t.Errorf("the signer approving = %v", err)
	}
	if err := decision(risky.ID, "bob", bobKey, bobPriv); err != nil {
		t.Errorf("bob approving = %v", err)
	}
	if got, _ := store.Get(ctx, risky.ID); got.Status != ApprovalApproved || got.DecidedBy != "bob" {
		t.Errorf("after bob = %+v", got)
	}
	if _, err := store.Decide(ctx, plain.ID, true, "alice", ""); err != nil {
		t.Errorf("a call the policy does not cover, decided typed = %v", err)
	}
	_ = bob

	// A quorum the enrolled operators cannot meet is refused at signing.
	if _, err := f.signWithApprovals(t, `{"separation_of_duties":true,"quorum":2}`); !errors.Is(err, roe.ErrInvalid) {
		t.Errorf("quorum 2 with one eligible operator = %v", err)
	}
	all, err := f.signWithApprovals(t, `{"quorum":2,"applies_to":"all"}`)
	if err != nil {
		t.Fatalf("quorum 2 counting the signer: %v", err)
	}
	two, err := store.Create(ctx, CreateApprovalInput{EngagementID: f.eng.ID, ToolName: "nmap", Reason: "held", RoEID: all.RoE.ID,
		ExpiresAt: time.Now().Add(time.Minute)})
	if err != nil || two.RequiredApprovals != 2 || two.ExcludedOperatorID != nil {
		t.Fatalf("quorum request = %+v, %v", two, err)
	}
	f.exec(t, `UPDATE harness.roe_documents SET document = '{"scope":"x"}' WHERE id = $1`, all.RoE.ID)
	if _, err := store.Create(ctx, CreateApprovalInput{EngagementID: f.eng.ID, ToolName: "nmap", Reason: "x", RoEID: all.RoE.ID,
		ExpiresAt: time.Now().Add(time.Minute)}); err == nil {
		t.Error("held a call under an unreadable approval policy")
	}
}

// An operator's own signed action, held under a policy that separates
// duties, is decided by someone else: not its sender, not the RoE's signer.
func TestApprovalSenderMayNotDecide(t *testing.T) {
	t.Parallel()
	f := newSignoffFixture(t, "sender")
	ctx := context.Background()
	bob, bobKey, bobPriv := f.enrol(t, "bob", 2)
	_, carolKey, carolPriv := f.enrol(t, "carol", 3)
	signed, err := f.signWithApprovals(t, `{"separation_of_duties":true}`)
	if err != nil {
		t.Fatal(err)
	}
	store := NewApprovals(f.pool)
	hold := func(tool string, requester int64) (ApprovalRequest, error) {
		return store.Create(ctx, CreateApprovalInput{EngagementID: f.eng.ID, ToolName: tool, Reason: "held", RoEID: signed.RoE.ID,
			SignoffID: signed.Signoff.ID, ExpiresAt: time.Now().Add(time.Minute), ForOperator: true, RequestedByOperatorID: requester})
	}
	req, err := hold("metasploit", bob.ID)
	if err != nil || req.RequestedByOperatorID == nil || *req.RequestedByOperatorID != bob.ID || !req.Strict() {
		t.Fatalf("held for bob = %+v, %v", req, err)
	}
	decide := func(who, keyID string, priv []byte) error {
		p, err := store.PrepareDecision(ctx, PrepareDecisionInput{ApprovalID: req.ID, Operator: who, KeyID: keyID, Approved: true})
		if err != nil {
			t.Fatalf("PrepareDecision: %v", err)
		}
		_, err = store.DecideSigned(ctx, req.ID, mustSign(t, priv, p.Statement), time.Time{})
		return err
	}
	if err := decide("bob", bobKey, bobPriv); !errors.Is(err, ErrSignoffRefused) || !strings.Contains(err.Error(), "bob asked for this action") {
		t.Errorf("the sender approving = %v", err)
	}
	if err := decide("carol", carolKey, carolPriv); err != nil {
		t.Errorf("carol approving = %v", err)
	}

	// Unsigned, the sender is unknown: a strict policy will not hold it.
	if _, err := hold("metasploit", 0); !errors.Is(err, ErrSignoffRefused) || !strings.Contains(err.Error(), "must be signed") {
		t.Errorf("an unsigned operator action under separation of duties = %v", err)
	}
	if plain, err := hold("nmap", 0); err != nil || plain.Strict() || plain.RequestedByOperatorID != nil {
		t.Errorf("an unsigned operator action the policy does not cover = %+v, %v", plain, err)
	}
}

func TestApprovalQuorum(t *testing.T) {
	t.Parallel()
	f := newSignoffFixture(t, "quorum")
	ctx := context.Background()
	_, bobKey, bobPriv := f.enrol(t, "bob", 2)
	signed, err := f.signWithApprovals(t, `{"quorum":2,"applies_to":"all"}`)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	store := NewApprovals(f.pool)
	var changes []string
	store.SetAudit(func(change string, req ApprovalRequest, _ *DeviationBudget) []events.ActivityEvent {
		changes = append(changes, change+":"+req.DecidedBy)
		return nil
	}, nil)
	hold := func() ApprovalRequest {
		t.Helper()
		req, err := store.Create(ctx, CreateApprovalInput{EngagementID: f.eng.ID, ToolName: "nmap", Reason: "held", RoEID: signed.RoE.ID,
			ExpiresAt: time.Now().Add(time.Minute)})
		if err != nil {
			t.Fatal(err)
		}
		return req
	}
	decide := func(id int64, who, keyID string, priv []byte, approved bool) (ApprovalRequest, error) {
		t.Helper()
		p, err := store.PrepareDecision(ctx, PrepareDecisionInput{ApprovalID: id, Operator: who, KeyID: keyID, Approved: approved})
		if err != nil {
			t.Fatalf("PrepareDecision: %v", err)
		}
		return store.DecideSigned(ctx, id, mustSign(t, priv, p.Statement), time.Time{})
	}

	req := hold()
	first, err := decide(req.ID, "bob", bobKey, bobPriv, true)
	if err != nil || first.Status != ApprovalPending || first.Approvals != 1 || first.RequiredApprovals != 2 {
		t.Fatalf("first approval = %+v, %v; want pending, 1 of 2", first, err)
	}
	if _, err := decide(req.ID, "bob", bobKey, bobPriv, true); !errors.Is(err, ErrSignoffRefused) || !strings.Contains(err.Error(), "already decided") {
		t.Errorf("the same operator twice = %v", err)
	}
	second, err := decide(req.ID, "alice", f.keyID, f.priv, true)
	if err != nil || second.Status != ApprovalApproved || second.Approvals != 2 || second.DecidedBy != "bob, alice" || second.DecisionSignoffID == nil {
		t.Fatalf("second approval = %+v, %v", second, err)
	}
	if strings.Join(changes, " ") != "requested: decision_recorded:bob decision_recorded:alice decided:bob, alice" {
		t.Errorf("observed changes = %v", changes)
	}

	// Every decision replays from its own row.
	s := NewSignoffs(f.pool)
	all, err := s.VerifyAll(ctx)
	if err != nil || !all.Valid {
		t.Fatalf("VerifyAll = %+v, %v", all, err)
	}
	var bobSignoff int64
	if err := f.pool.QueryRow(ctx, `SELECT signoff_id FROM harness.approval_decisions WHERE approval_id = $1 ORDER BY id LIMIT 1`, req.ID).Scan(&bobSignoff); err != nil {
		t.Fatal(err)
	}
	f.exec(t, `UPDATE harness.approval_decisions SET approved = false WHERE signoff_id = $1`, bobSignoff)
	if v := verifyOK(t, s, bobSignoff); v.Valid {
		t.Error("a flipped stored decision still replays")
	}

	// Any denial denies at once.
	denied := hold()
	out, err := decide(denied.ID, "bob", bobKey, bobPriv, false)
	if err != nil || out.Status != ApprovalDenied || out.DecidedBy != "bob" {
		t.Errorf("a denial = %+v, %v", out, err)
	}
	if _, err := store.PrepareDecision(ctx, PrepareDecisionInput{ApprovalID: denied.ID, Operator: "alice", KeyID: f.keyID, Approved: true}); !errors.Is(err, ErrApprovalClosed) {
		t.Errorf("deciding a denied request = %v", err)
	}
}
