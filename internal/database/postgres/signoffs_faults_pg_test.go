package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"tester-harness/internal/attest"
	"tester-harness/internal/findings"
)

// sigRuns bounds the runs of one fail-in-turn loop; what a run signs is
// staged before the loop, so a failed run's tables are compared like for like.
const sigRuns = 90

// sigRig is a sign-off fixture whose stores under test run on a second pool
// handle with a fault set; the fixture's own pool never fails.
type sigRig struct {
	signoffFixture
	fp *Pool
	fs *faultSet
}

func newSigRig(t *testing.T, name string) sigRig {
	t.Helper()
	f := newSignoffFixture(t, name)
	fp := &Pool{Pool: f.pool.Pool, logger: f.pool.logger}
	return sigRig{signoffFixture: f, fp: fp, fs: withFaults(fp)}
}

// sigStage builds one item per possible run before any fault is armed.
func sigStage[T any](mk func(i int) T) []T {
	out := make([]T, sigRuns)
	for i := range out {
		out[i] = mk(i)
	}
	return out
}

func sigPick[T any](t *testing.T, staged []T, run int) T {
	t.Helper()
	if run > len(staged) {
		t.Fatalf("run %d is beyond the %d staged", run, len(staged))
	}
	return staged[run-1]
}

// sigFailed checks the loop failed at least one statement of each kind.
func sigFailed(t *testing.T, got map[string]int, kinds ...string) {
	t.Helper()
	for _, k := range kinds {
		if got[k] == 0 {
			t.Errorf("failed %v, want a %s among them", got, k)
		}
	}
}

// sigHash is a distinct statement digest for a run of the loop tagged tag.
func sigHash(tag, run int) string { return fmt.Sprintf("%x%063d", tag, run) }

func (r sigRig) sigHeld(t *testing.T) ApprovalRequest {
	t.Helper()
	req, err := NewApprovals(r.pool).Create(context.Background(), CreateApprovalInput{
		EngagementID: r.eng.ID, ToolName: "sqlmap", Reason: "an ask rule matched", Rule: "intercept_ask",
		Args: map[string]any{"argv": []string{"-u", "https://app.example.com/?id=1"}}, ExpiresAt: time.Now().Add(time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func (r sigRig) sigFinding(t *testing.T, fingerprint string) int64 {
	t.Helper()
	var id int64
	if err := r.pool.QueryRow(context.Background(), `INSERT INTO harness.vulnerabilities (engagement_id, target_id, title, severity, fingerprint)
		SELECT id, target_id, 'Weak TLS', 'low', $2 FROM harness.engagements WHERE id = $1 RETURNING id`, r.eng.ID, fingerprint).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func (r sigRig) sigCheckpoint(t *testing.T) Checkpoint {
	t.Helper()
	c, err := NewCheckpoints(r.pool).Open(context.Background(), OpenCheckpointInput{EngagementID: r.eng.ID, Blocking: true,
		Title: "Pivot", Question: "Go deeper?", Options: []string{"yes", "no"}})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (r sigRig) sigSign(t *testing.T, p PreparedSignoff, err error) attest.Envelope {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	return mustSign(t, r.priv, p.Statement)
}

func TestSigSignoffsStore(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	r := newSigRig(t, "sig-store")
	s := NewSignoffs(r.fp)
	input := func(tag, run int) SignoffInput {
		return SignoffInput{
			Kind: "roe", EngagementID: &r.eng.ID,
			Statement:       fmt.Appendf(nil, `{"tag":%d,"run":%d}`, tag, run),
			StatementSHA256: sigHash(tag, run),
			Envelope:        json.RawMessage(`{"payloadType":"x","payload":"e30","signatures":[]}`),
			OperatorID:      r.op.ID, KeyID: r.keyID, ChainHead: "h",
		}
	}

	t.Run("insert", func(t *testing.T) {
		got := failEachStatement(t, r.fp, r.fs, true, func(run int) error {
			tx, err := r.fp.Begin(ctx)
			if err != nil {
				return err
			}
			defer func() { _ = tx.Rollback(ctx) }()
			sf, err := s.Insert(ctx, tx, input(1, run))
			if err != nil {
				return err
			}
			if string(sf.Subject) != `{}` {
				t.Errorf("subject = %s, want the empty default", sf.Subject)
			}
			return tx.Commit(ctx)
		})
		sigFailed(t, got, stmtBegin, stmtRow, stmtCommit)
	})

	t.Run("replay", func(t *testing.T) {
		got := failEachStatement(t, r.fp, r.fs, true, func(run int) error {
			tx, err := r.fp.Begin(ctx)
			if err != nil {
				return err
			}
			defer func() { _ = tx.Rollback(ctx) }()
			first, err := s.Insert(ctx, tx, input(2, run))
			if err != nil {
				return err
			}
			again, err := s.Insert(ctx, tx, input(2, run))
			if err != nil {
				return err
			}
			if again.ID != first.ID {
				t.Errorf("replay wrote row %d, want %d", again.ID, first.ID)
			}
			return tx.Commit(ctx)
		})
		sigFailed(t, got, stmtBegin, stmtRow, stmtCommit)
		if got[stmtRow] < 3 {
			t.Errorf("failed %v, want the replay's insert and lookup among them", got)
		}
	})

	t.Run("reads", func(t *testing.T) {
		tx, err := r.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		stored, err := NewSignoffs(r.pool).Insert(ctx, tx, input(3, 1))
		if err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		got := failEachStatement(t, r.fp, r.fs, true, func(int) error {
			sf, err := s.Get(ctx, stored.ID)
			if err != nil {
				return err
			}
			list, err := s.ListForEngagement(ctx, r.eng.ID)
			if err != nil {
				return err
			}
			if sf.ID != stored.ID || len(list) == 0 || list[0].ID != stored.ID {
				t.Errorf("Get = %+v, list = %+v", sf, list)
			}
			return nil
		})
		sigFailed(t, got, stmtRow, stmtQuery, stmtQuery+" read")
	})
}

func TestSigSignoffsInsertRefusals(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	r := newSigRig(t, "sig-refuse")
	s := NewSignoffs(r.pool)
	good := SignoffInput{Kind: "roe", Statement: []byte(`{}`), StatementSHA256: strings.Repeat("a", 64),
		Envelope: json.RawMessage(`{}`), OperatorID: r.op.ID, KeyID: r.keyID}
	if _, err := s.Insert(ctx, nil, good); err == nil || !strings.Contains(err.Error(), "transaction") {
		t.Errorf("Insert without a transaction = %v", err)
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for name, mut := range map[string]func(*SignoffInput){
		"no statement": func(in *SignoffInput) { in.Statement = nil },
		"no digest":    func(in *SignoffInput) { in.StatementSHA256 = " " },
		"no envelope":  func(in *SignoffInput) { in.Envelope = nil },
		"no operator":  func(in *SignoffInput) { in.OperatorID = 0 },
		"no key":       func(in *SignoffInput) { in.KeyID = "" },
	} {
		in := good
		mut(&in)
		if _, err := s.Insert(ctx, tx, in); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	sf, err := s.Insert(ctx, tx, good)
	if err != nil || string(sf.Subject) != `{}` {
		t.Errorf("Insert = %+v, %v; want the empty subject default", sf, err)
	}
}

func TestSigPrepareStatements(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	r := newSigRig(t, "sig-prepare")
	held := r.sigHeld(t)
	finding := r.sigFinding(t, "fp-prepare")
	cp := r.sigCheckpoint(t)
	session := fmt.Sprintf("engagement-%d", r.eng.ID)
	check := func(t *testing.T, p PreparedSignoff, kind string) {
		t.Helper()
		if p.Statement.Kind != kind || p.Summary == "" || len(p.Canonical) == 0 {
			t.Errorf("prepared = %+v, want a %s statement", p, kind)
		}
	}

	t.Run("roe", func(t *testing.T) {
		got := failEachStatement(t, r.fp, r.fs, true, func(int) error {
			p, err := NewRoEs(r.fp).PrepareSignoff(ctx, PrepareRoESignoffInput{EngagementID: r.eng.ID, Operator: "alice", KeyID: r.keyID, Attestation: "reviewed"})
			if err == nil {
				check(t, p, SignoffKindRoE)
			}
			return err
		})
		sigFailed(t, got, stmtBegin, stmtRow)
	})
	t.Run("roe under an authorization", func(t *testing.T) {
		a, _, err := r.auths.Create(ctx, CreateAuthorizationInput{Title: "t", ClientName: "c", Document: []byte("contract"), AttestedBy: "op"})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := r.engs.SetAuthorization(ctx, r.eng.ID, a.ID, nil); err != nil {
			t.Fatal(err)
		}
		got := failEachStatement(t, r.fp, r.fs, true, func(int) error {
			p, err := NewRoEs(r.fp).PrepareSignoff(ctx, PrepareRoESignoffInput{EngagementID: r.eng.ID, Operator: "alice", KeyID: r.keyID, Attestation: "reviewed"})
			if err == nil && !strings.Contains(p.Summary, a.DocumentSHA256) {
				t.Errorf("summary %q does not name the authorization", p.Summary)
			}
			return err
		})
		sigFailed(t, got, stmtBegin, stmtRow)
	})
	t.Run("authorization", func(t *testing.T) {
		doc := []byte("%PDF prepared")
		got := failEachStatement(t, r.fp, r.fs, true, func(int) error {
			p, err := NewAuthorizations(r.fp).PrepareSignoff(ctx, PrepareAuthorizationSignoffInput{Operator: "alice", KeyID: r.keyID,
				Attestation: "checked", DocumentSHA256: digestOf(doc), ClientName: "Acme"})
			if err == nil {
				check(t, p, SignoffKindAuthorization)
			}
			return err
		})
		sigFailed(t, got, stmtRow)
	})
	t.Run("approval", func(t *testing.T) {
		got := failEachStatement(t, r.fp, r.fs, true, func(int) error {
			p, err := NewApprovals(r.fp).PrepareDecision(ctx, PrepareDecisionInput{ApprovalID: held.ID, Operator: "alice", KeyID: r.keyID, Approved: true})
			if err == nil {
				check(t, p, SignoffKindApproval)
			}
			return err
		})
		sigFailed(t, got, stmtRow)
	})
	t.Run("triage", func(t *testing.T) {
		got := failEachStatement(t, r.fp, r.fs, true, func(int) error {
			p, err := NewEngagements(r.fp).PrepareTriage(ctx, PrepareTriageInput{FindingID: finding, Operator: "alice", KeyID: r.keyID,
				To: findings.AcceptedRisk, Note: "legacy clients"})
			if err == nil {
				check(t, p, SignoffKindRiskAcceptance)
			}
			return err
		})
		sigFailed(t, got, stmtRow)
	})
	t.Run("checkpoint", func(t *testing.T) {
		got := failEachStatement(t, r.fp, r.fs, true, func(int) error {
			p, err := NewCheckpoints(r.fp).PrepareAnswer(ctx, PrepareAnswerInput{ID: cp.ID, Operator: "alice", KeyID: r.keyID, Answer: "stay", Choice: "no"})
			if err == nil {
				check(t, p, SignoffKindCheckpoint)
			}
			return err
		})
		sigFailed(t, got, stmtRow)
	})
	t.Run("terminal send", func(t *testing.T) {
		got := failEachStatement(t, r.fp, r.fs, true, func(int) error {
			p, err := NewTerminalSends(r.fp).Prepare(ctx, PrepareTerminalSendInput{EngagementID: r.eng.ID, Session: session, Line: "id",
				Operator: "alice", KeyID: r.keyID})
			if err == nil {
				check(t, p, SignoffKindTerminalSend)
			}
			return err
		})
		sigFailed(t, got, stmtRow)
	})
}

func TestSigPrepareStatementRefusals(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	r := newSigRig(t, "sig-prepare-refuse")
	if _, err := prepareStatement(ctx, r.pool, r.ops, statementRequest{Operator: "alice", KeyID: r.keyID, Kind: SignoffKindRoE}); !errors.Is(err, ErrSignoffRefused) {
		t.Errorf("no attestation = %v", err)
	}
	if _, err := prepareStatement(ctx, r.pool, r.ops, statementRequest{Operator: "alice", KeyID: "nokey", Attestation: "x", Kind: SignoffKindRoE}); !errors.Is(err, ErrSignoffRefused) {
		t.Errorf("unknown key = %v", err)
	}
}

func TestSigSignedWrites(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	r := newSigRig(t, "sig-writes")
	session := fmt.Sprintf("engagement-%d", r.eng.ID)

	t.Run("authorization", func(t *testing.T) {
		type item struct {
			doc []byte
			env attest.Envelope
		}
		staged := sigStage(func(i int) item {
			doc := fmt.Appendf(nil, "%%PDF signed agreement %d", i)
			from, until := authFrom, authUntil
			p, err := NewAuthorizations(r.pool).PrepareSignoff(ctx, PrepareAuthorizationSignoffInput{Operator: "alice", KeyID: r.keyID,
				Attestation: "checked", DocumentSHA256: digestOf(doc), ClientName: "Acme", ValidFrom: &from, ValidUntil: &until})
			return item{doc, r.sigSign(t, p, err)}
		})
		got := failEachStatement(t, r.fp, r.fs, true, func(run int) error {
			it := sigPick(t, staged, run)
			from, until := authFrom, authUntil
			rec, created, err := NewAuthorizations(r.fp).Create(ctx, CreateAuthorizationInput{Title: "MSA", ClientName: "Acme", Document: it.doc,
				ValidFrom: &from, ValidUntil: &until, Envelope: &it.env, RequireSignature: true})
			if err == nil && (!created || rec.Assurance != AssuranceSigned) {
				t.Errorf("Create = %+v, created %v", rec, created)
			}
			return err
		})
		sigFailed(t, got, stmtBegin, stmtRow, stmtCommit)
	})

	t.Run("approval", func(t *testing.T) {
		type item struct {
			id  int64
			env attest.Envelope
		}
		staged := sigStage(func(int) item {
			req := r.sigHeld(t)
			p, err := NewApprovals(r.pool).PrepareDecision(ctx, PrepareDecisionInput{ApprovalID: req.ID, Operator: "alice", KeyID: r.keyID, Approved: true, Note: "reviewed"})
			return item{req.ID, r.sigSign(t, p, err)}
		})
		got := failEachStatement(t, r.fp, r.fs, true, func(run int) error {
			it := sigPick(t, staged, run)
			req, err := NewApprovals(r.fp).DecideSigned(ctx, it.id, it.env, time.Time{})
			if err == nil && (req.Status != ApprovalApproved || req.DecisionSignoffID == nil) {
				t.Errorf("DecideSigned = %+v", req)
			}
			return err
		})
		sigFailed(t, got, stmtBegin, stmtRow, stmtCommit)
	})

	t.Run("approval past its deadline", func(t *testing.T) {
		type item struct {
			id  int64
			env attest.Envelope
		}
		staged := sigStage(func(int) item {
			req := r.sigHeld(t)
			p, err := NewApprovals(r.pool).PrepareDecision(ctx, PrepareDecisionInput{ApprovalID: req.ID, Operator: "alice", KeyID: r.keyID, Approved: true})
			return item{req.ID, r.sigSign(t, p, err)}
		})
		late := time.Now().Add(time.Hour)
		got := failEachStatement(t, r.fp, r.fs, true, func(run int) error {
			it := sigPick(t, staged, run)
			_, err := NewApprovals(r.fp).DecideSigned(ctx, it.id, it.env, late)
			if errors.Is(err, ErrApprovalClosed) {
				return nil
			}
			return err
		})
		sigFailed(t, got, stmtBegin, stmtRow)
	})

	t.Run("triage", func(t *testing.T) {
		type item struct {
			id  int64
			env attest.Envelope
		}
		staged := sigStage(func(i int) item {
			id := r.sigFinding(t, fmt.Sprintf("fp-triage-%d", i))
			p, err := NewEngagements(r.pool).PrepareTriage(ctx, PrepareTriageInput{FindingID: id, Operator: "alice", KeyID: r.keyID,
				To: findings.AcceptedRisk, Note: "legacy clients"})
			return item{id, r.sigSign(t, p, err)}
		})
		got := failEachStatement(t, r.fp, r.fs, true, func(run int) error {
			it := sigPick(t, staged, run)
			ev, err := NewEngagements(r.fp).TriageSigned(ctx, it.id, findings.AcceptedRisk, "legacy clients", it.env, time.Time{})
			if err == nil && (ev.SignoffID == nil || ev.Actor != "alice") {
				t.Errorf("TriageSigned = %+v", ev)
			}
			return err
		})
		sigFailed(t, got, stmtBegin, stmtRow, stmtCommit)
	})

	t.Run("checkpoint", func(t *testing.T) {
		type item struct {
			id  int64
			env attest.Envelope
		}
		staged := sigStage(func(int) item {
			c := r.sigCheckpoint(t)
			p, err := NewCheckpoints(r.pool).PrepareAnswer(ctx, PrepareAnswerInput{ID: c.ID, Operator: "alice", KeyID: r.keyID, Answer: "stay", Choice: "no"})
			return item{c.ID, r.sigSign(t, p, err)}
		})
		got := failEachStatement(t, r.fp, r.fs, true, func(run int) error {
			it := sigPick(t, staged, run)
			c, err := NewCheckpoints(r.fp).AnswerSigned(ctx, it.id, "stay", "no", it.env, time.Time{}, nil)
			if err == nil && (c.Status != CheckpointAnswered || c.SignoffID == nil) {
				t.Errorf("AnswerSigned = %+v", c)
			}
			return err
		})
		sigFailed(t, got, stmtBegin, stmtRow, stmtCommit)
	})

	t.Run("terminal send", func(t *testing.T) {
		store := NewTerminalSends(r.pool)
		staged := sigStage(func(i int) attest.Envelope {
			p, err := store.Prepare(ctx, PrepareTerminalSendInput{EngagementID: r.eng.ID, Session: session, Line: fmt.Sprintf("echo %d", i),
				Operator: "alice", KeyID: r.keyID})
			return r.sigSign(t, p, err)
		})
		got := failEachStatement(t, r.fp, r.fs, true, func(run int) error {
			env := sigPick(t, staged, run)
			out, err := NewTerminalSends(r.fp).Record(ctx, TerminalSendInput{EngagementID: r.eng.ID, Session: session,
				Line: fmt.Sprintf("echo %d", run-1), Masked: "echo", Envelope: &env})
			if err == nil && (out.SignoffID == 0 || out.By != "alice") {
				t.Errorf("Record = %+v", out)
			}
			return err
		})
		sigFailed(t, got, stmtBegin, stmtRow, stmtExec, stmtCommit)
	})

	t.Run("terminal send attested by name", func(t *testing.T) {
		got := failEachStatement(t, r.fp, r.fs, true, func(int) error {
			out, err := NewTerminalSends(r.fp).Record(ctx, TerminalSendInput{EngagementID: r.eng.ID, Session: session,
				Line: "id", Masked: "id", By: "bob"})
			if err == nil && (out.SignoffID != 0 || out.By != "bob") {
				t.Errorf("Record = %+v", out)
			}
			return err
		})
		sigFailed(t, got, stmtBegin, stmtRow, stmtCommit)
	})
}
