package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"tester-harness/internal/attest"
	"tester-harness/internal/findings"
)

// sigWorld is a rig with one genuine sign-off of every kind a store can hold.
type sigWorld struct {
	sigRig
	ids   map[string]int64
	order []string
}

func newSigWorld(t *testing.T) sigWorld {
	t.Helper()
	ctx := context.Background()
	r := newSigRig(t, "sig-world")
	w := sigWorld{sigRig: r, ids: map[string]int64{}}
	add := func(name string, id int64) {
		w.ids[name] = id
		w.order = append(w.order, name)
	}
	add("roe", r.signedRoE(t))

	auths := NewAuthorizations(r.pool)
	doc := []byte("%PDF signed without a scope")
	p, err := auths.PrepareSignoff(ctx, PrepareAuthorizationSignoffInput{Operator: "alice", KeyID: r.keyID,
		Attestation: "checked", DocumentSHA256: digestOf(doc), ClientName: "Acme"})
	env := r.sigSign(t, p, err)
	rec, _, err := auths.Create(ctx, CreateAuthorizationInput{Title: "MSA", ClientName: "Acme", Document: doc, Envelope: &env, RequireSignature: true})
	if err != nil {
		t.Fatal(err)
	}
	add("authorization", *rec.SignoffID)
	p, err = auths.PrepareScope(ctx, PrepareScopeInput{AuthorizationID: rec.ID, Operator: "alice", KeyID: r.keyID, Attestation: "scope", Scope: testScope})
	env = r.sigSign(t, p, err)
	scoped, err := auths.RecordScope(ctx, RecordScopeInput{AuthorizationID: rec.ID, Scope: testScope, Envelope: &env})
	if err != nil {
		t.Fatal(err)
	}
	add("authorization scope", *scoped.ScopeSignoffID)

	approvals := NewApprovals(r.pool)
	decide := func(req ApprovalRequest) ApprovalRequest {
		t.Helper()
		p, err := approvals.PrepareDecision(ctx, PrepareDecisionInput{ApprovalID: req.ID, Operator: "alice", KeyID: r.keyID, Approved: true, Note: "reviewed"})
		out, err := approvals.DecideSigned(ctx, req.ID, r.sigSign(t, p, err), time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	add("approval", *decide(r.sigHeld(t)).DecisionSignoffID)
	strict := r.sigHeld(t)
	r.exec(t, `UPDATE harness.approval_requests SET required_approvals = 2 WHERE id = $1`, strict.ID)
	decide(strict)
	var quorum int64
	if err := r.pool.QueryRow(ctx, `SELECT signoff_id FROM harness.approval_decisions WHERE approval_id = $1`, strict.ID).Scan(&quorum); err != nil {
		t.Fatal(err)
	}
	add("approval quorum", quorum)

	cp := r.sigCheckpoint(t)
	pa, err := NewCheckpoints(r.pool).PrepareAnswer(ctx, PrepareAnswerInput{ID: cp.ID, Operator: "alice", KeyID: r.keyID, Answer: "stay", Choice: "no"})
	answered, err2 := NewCheckpoints(r.pool).AnswerSigned(ctx, cp.ID, "stay", "no", r.sigSign(t, pa, err), time.Time{}, nil)
	if err2 != nil {
		t.Fatal(err2)
	}
	add("checkpoint", *answered.SignoffID)

	fid := r.sigFinding(t, "fp-world")
	engs := NewEngagements(r.pool)
	pt, err := engs.PrepareTriage(ctx, PrepareTriageInput{FindingID: fid, Operator: "alice", KeyID: r.keyID, To: findings.AcceptedRisk, Note: "legacy"})
	ev, err2 := engs.TriageSigned(ctx, fid, findings.AcceptedRisk, "legacy", r.sigSign(t, pt, err), time.Time{})
	if err2 != nil {
		t.Fatal(err2)
	}
	add("triage", *ev.SignoffID)

	sends := NewTerminalSends(r.pool)
	session := fmt.Sprintf("engagement-%d", r.eng.ID)
	ps, err := sends.Prepare(ctx, PrepareTerminalSendInput{EngagementID: r.eng.ID, Session: session, Line: "id", Operator: "alice", KeyID: r.keyID})
	env = r.sigSign(t, ps, err)
	sent, err := sends.Record(ctx, TerminalSendInput{EngagementID: r.eng.ID, Session: session, Line: "id", Masked: "id", Envelope: &env})
	if err != nil {
		t.Fatal(err)
	}
	add("terminal send", sent.SignoffID)
	return w
}

// sigVerdict is an error unless the verification found the sign-off valid:
// a database failure must never read as a good signature.
func sigVerdict(v SignoffVerification, err error) error {
	if err != nil {
		return err
	}
	if !v.Valid {
		return fmt.Errorf("%w: sign-off %d failed %v", errFault, v.ID, v.Failed())
	}
	return nil
}

func TestSigVerifyUnderFaults(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	w := newSigWorld(t)
	s := NewSignoffs(w.fp)
	for _, name := range w.order {
		id := w.ids[name]
		t.Run(name, func(t *testing.T) {
			got := failEachStatement(t, w.fp, w.fs, true, func(int) error {
				return sigVerdict(s.Verify(ctx, id))
			})
			sigFailed(t, got, stmtRow)
		})
	}
	t.Run("all", func(t *testing.T) {
		got := failEachStatement(t, w.fp, w.fs, true, func(int) error {
			all, err := s.VerifyAll(ctx)
			if err != nil {
				return err
			}
			if !all.Valid || all.Checked != len(w.ids) {
				return fmt.Errorf("%w: VerifyAll = %+v", errFault, all)
			}
			return nil
		})
		sigFailed(t, got, stmtRow, stmtQuery, stmtQuery+" read")
	})
}

// sigPlant stores a sign-off the operator's key genuinely signed over a
// statement shaped by edit, so one check can be failed at a time.
func (r sigRig) sigPlant(t *testing.T, label string, edit func(*attest.Statement)) int64 {
	t.Helper()
	ctx := context.Background()
	p, err := NewTerminalSends(r.pool).Prepare(ctx, PrepareTerminalSendInput{EngagementID: r.eng.ID, Session: "s", Line: "id",
		Operator: "alice", KeyID: r.keyID, Attestation: label})
	if err != nil {
		t.Fatal(err)
	}
	st := p.Statement
	edit(&st)
	env := mustSign(t, r.priv, st)
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(payload)
	in := SignoffInput{Kind: st.Kind, Subject: st.Subject, Statement: payload, StatementSHA256: hex.EncodeToString(sum[:]),
		Envelope: raw, OperatorID: r.op.ID, KeyID: st.KeyID, ChainHead: st.ChainHead}
	if st.EngagementID != 0 {
		in.EngagementID = &st.EngagementID
	}
	if st.ChainRowID != 0 {
		in.ChainRowID = &st.ChainRowID
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	sf, err := NewSignoffs(r.pool).Insert(ctx, tx, in)
	if err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return sf.ID
}

// sigExpect checks the named check failed with a detail containing want.
func sigExpect(t *testing.T, v SignoffVerification, name, want string) {
	t.Helper()
	for _, c := range v.Checks {
		if c.Name != name {
			continue
		}
		if c.OK || !strings.Contains(c.Detail, want) {
			t.Errorf("check %s = ok %v, %q; want a failure naming %q", name, c.OK, c.Detail, want)
		}
		return
	}
	t.Errorf("no %s check in %+v", name, v.Checks)
}

func TestSigVerifyStoredRecordTampered(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	r := newSigRig(t, "sig-record")
	bob, _, _ := r.enrol(t, "bob", 2)
	s := NewSignoffs(r.pool)
	identity := func(*attest.Statement) {}
	for name, tc := range map[string]struct {
		edit   func(*attest.Statement)
		sql    string
		args   []any
		check  string
		detail string
	}{
		"the kind":       {identity, `UPDATE harness.signoffs SET kind = 'roe' WHERE id = $1`, nil, CheckRecord, "recorded kind"},
		"the engagement": {identity, `UPDATE harness.signoffs SET engagement_id = NULL WHERE id = $1`, nil, CheckRecord, "recorded engagement"},
		"the anchor":     {identity, `UPDATE harness.signoffs SET chain_head = 'x' WHERE id = $1`, nil, CheckRecord, "chain anchor differs"},
		"the subject":    {identity, `UPDATE harness.signoffs SET subject = '{"a":1}' WHERE id = $1`, nil, CheckRecord, "subject differs"},
		"the operator":   {identity, `UPDATE harness.signoffs SET operator_id = $2 WHERE id = $1`, []any{bob.ID}, CheckRecord, "belongs to"},
		"the payload encoding": {identity, `UPDATE harness.signoffs SET envelope = jsonb_set(envelope, '{payload}', '"%%%"') WHERE id = $1`, nil,
			CheckEnvelope, "not base64"},
		"the envelope": {identity, `UPDATE harness.signoffs SET envelope = '[]'::jsonb WHERE id = $1`, nil, CheckSignature, "unreadable"},
		"an extra signature": {identity, `UPDATE harness.signoffs SET envelope = jsonb_set(envelope, '{signatures}',
			envelope->'signatures' || jsonb_build_array(jsonb_build_object('keyid', key_id, 'sig', 'AAAA'))) WHERE id = $1`, nil,
			CheckSignature, "does not verify"},
		"the statement itself": {identity, `UPDATE harness.signoffs SET statement = 'not json'::bytea,
			envelope = jsonb_set(envelope, '{payload}', to_jsonb(encode('not json'::bytea, 'base64'))) WHERE id = $1`, nil,
			CheckRecord, "unreadable"},
		"a statement with a dangling head": {func(st *attest.Statement) { st.ChainRowID, st.ChainHead = 0, "abc" }, "", nil,
			CheckChainAnchor, "without chain_row_id"},
		"a statement anchored on no row": {func(st *attest.Statement) { st.ChainRowID = 1 << 40 }, "", nil,
			CheckChainAnchor, "sealed audit row"},
	} {
		id := r.sigPlant(t, name, tc.edit)
		if tc.sql != "" {
			r.exec(t, tc.sql, append([]any{id}, tc.args...)...)
		}
		v, err := s.Verify(ctx, id)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if v.Valid {
			t.Errorf("%s: still verifies", name)
		}
		t.Run(name, func(t *testing.T) { sigExpect(t, v, tc.check, tc.detail) })
	}
}

func TestSigVerifySubjectRules(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	r := newSigRig(t, "sig-subjects")
	s := NewSignoffs(r.pool)
	kinds := []string{SignoffKindRoE, SignoffKindAuthorization, SignoffKindAuthorizationScope, SignoffKindCheckpoint,
		SignoffKindRiskAcceptance, SignoffKindFalsePositive, SignoffKindTerminalSend, SignoffKindApproval, SignoffKindPoCApproval}
	for _, kind := range kinds {
		for subject, want := range map[string]string{
			`{"bogus":1}`: "unreadable",
			`{}`:          "no ",
		} {
			id := r.sigPlant(t, kind+subject, func(st *attest.Statement) { st.Kind, st.Subject = kind, json.RawMessage(subject) })
			v, err := s.Verify(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			t.Run(kind+" "+subject, func(t *testing.T) { sigExpect(t, v, CheckSubject, want) })
		}
	}
	id := r.sigPlant(t, "mystery", func(st *attest.Statement) { st.Kind = "mystery" })
	v, err := s.Verify(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	sigExpect(t, v, CheckSubject, "no rule recomputes")
}

func TestSigVerifyRecordsMovedElsewhere(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	w := newSigWorld(t)
	s := NewSignoffs(w.pool)
	other := w.start(t, "sig-other", EngagementPlanned)
	for _, tc := range []struct{ name, kind, sql, detail string }{
		{"the approval, expired", "approval", `UPDATE harness.approval_requests SET status = 'expired' WHERE decision_signoff_id = $1`, "not decided"},
		{"the RoE", "roe", `UPDATE harness.roe_documents SET engagement_id = $2 WHERE signoff_id = $1`, "belongs to engagement"},
		{"the checkpoint", "checkpoint", `UPDATE harness.operator_checkpoints SET engagement_id = $2 WHERE signoff_id = $1`, "belongs to engagement"},
		{"the approval", "approval", `UPDATE harness.approval_requests SET engagement_id = $2 WHERE decision_signoff_id = $1`, "belongs to engagement"},
		{"the decision of a quorum", "approval quorum", `UPDATE harness.approval_requests SET engagement_id = $2 WHERE id = (
			SELECT approval_id FROM harness.approval_decisions WHERE signoff_id = $1)`, "belongs to engagement"},
		{"the triage move", "triage", `UPDATE harness.finding_events SET engagement_id = $2 WHERE signoff_id = $1`, "belongs to engagement"},
		{"the terminal send", "terminal send", `UPDATE harness.activity_events SET engagement_id = $2 WHERE payload->>'signoff_id' = $1::bigint::text`, "not on engagement"},
	} {
		id := w.ids[tc.kind]
		args := []any{id}
		if strings.Contains(tc.sql, "$2") {
			args = append(args, other.ID)
		}
		w.exec(t, tc.sql, args...)
		v, err := s.Verify(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		t.Run(tc.name, func(t *testing.T) { sigExpect(t, v, CheckSubject, tc.detail) })
	}
}
