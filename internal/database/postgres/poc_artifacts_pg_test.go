package postgres

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"tester-harness/internal/attest"
)

func draftPoCInput(engID int64, body string) DraftPoCInput {
	return DraftPoCInput{
		EngagementID:  engID,
		CVEID:         "CVE-2021-44228",
		SourceRefs:    []any{"https://example.com/advisory"},
		Language:      PoCLanguagePython,
		Body:          body,
		PredicateKind: "output_contains",
		PredicateMark: "pwned",
		DraftedBy:     "agent:conn-1",
	}
}

func TestPoCDraftSubmitResolve(t *testing.T) {
	t.Parallel()
	f := newRoEFixture(t)
	pool := f.pool
	store := NewPoCArtifacts(pool)
	ctx := context.Background()
	eng := f.start(t, "poc-draft", EngagementPlanned)

	rec, err := store.Draft(ctx, draftPoCInput(eng.ID, "print('x')"))
	if err != nil {
		t.Fatalf("Draft: %v", err)
	}
	if rec.Status != PoCStatusDraft || rec.BodySHA256 != PoCBodyDigest("print('x')") || rec.DraftedBy != "agent:conn-1" {
		t.Errorf("draft = %+v", rec)
	}
	if got, err := store.Get(ctx, rec.ID); err != nil || got.Status != PoCStatusDraft {
		t.Errorf("Get = %+v, %v", got, err)
	}

	// A draft cannot run: it resolves as unknown.
	if _, err := store.ResolveApproved(ctx, eng.ID, rec.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("ResolveApproved(draft) = %v, want ErrNotFound", err)
	}

	sub, err := store.Submit(ctx, rec.ID, eng.ID)
	if err != nil {
		t.Fatalf("Submit: %v", err)
	}
	if sub.Status != PoCStatusSubmitted {
		t.Errorf("submitted = %+v", sub)
	}
	if _, err := store.ResolveApproved(ctx, eng.ID, rec.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("ResolveApproved(submitted) = %v, want ErrNotFound", err)
	}

	list, err := store.List(ctx, eng.ID, "", 50)
	if err != nil || len(list) != 1 || list[0].Status != PoCStatusSubmitted {
		t.Errorf("List = %+v, %v", list, err)
	}
	submitted, err := store.List(ctx, 0, PoCStatusSubmitted, 50)
	if err != nil || len(submitted) != 1 || submitted[0].ID != rec.ID {
		t.Errorf("List submitted queue = %+v, %v", submitted, err)
	}
}

func TestPoCDraftValidation(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	store := NewPoCArtifacts(pool)
	ctx := context.Background()

	if _, err := store.Draft(ctx, DraftPoCInput{}); err == nil || !strings.Contains(err.Error(), "engagement_id") {
		t.Errorf("missing engagement = %v", err)
	}
	if _, err := store.Draft(ctx, DraftPoCInput{EngagementID: 1, Language: "perl", Body: "x", DraftedBy: "a"}); err == nil || !strings.Contains(err.Error(), "language") {
		t.Errorf("bad language = %v", err)
	}
	if _, err := store.Draft(ctx, DraftPoCInput{EngagementID: 1, Language: "python", Body: "  ", DraftedBy: "a"}); err == nil || !strings.Contains(err.Error(), "body") {
		t.Errorf("empty body = %v", err)
	}
	if _, err := store.Draft(ctx, DraftPoCInput{EngagementID: 1, Language: "python", Body: "x", DraftedBy: " "}); err == nil || !strings.Contains(err.Error(), "drafted_by") {
		t.Errorf("missing drafted_by = %v", err)
	}
	var nilStore *PoCArtifacts
	if _, err := nilStore.Draft(ctx, DraftPoCInput{}); err == nil {
		t.Error("nil store drafted")
	}
	if _, err := nilStore.ResolveApproved(ctx, 1, 1); err == nil {
		t.Error("nil store resolved")
	}
}

func TestPoCReviseSupersedes(t *testing.T) {
	t.Parallel()
	f := newRoEFixture(t)
	store := NewPoCArtifacts(f.pool)
	ctx := context.Background()
	eng := f.start(t, "poc-supersede", EngagementPlanned)

	rec, err := store.Draft(ctx, draftPoCInput(eng.ID, "v1"))
	if err != nil {
		t.Fatal(err)
	}
	// Revising a draft edits it in place (same id).
	revised, err := store.Draft(ctx, DraftPoCInput{
		EngagementID: eng.ID, Language: PoCLanguagePython, Body: "v1b", DraftedBy: "agent:conn-1", ReviseID: rec.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if revised.ID != rec.ID || revised.Status != PoCStatusDraft || revised.BodySHA256 != PoCBodyDigest("v1b") {
		t.Errorf("revised draft = %+v", revised)
	}

	if _, err := store.Submit(ctx, rec.ID, eng.ID); err != nil {
		t.Fatal(err)
	}
	// Revising a submitted PoC supersedes it and starts a new draft.
	next, err := store.Draft(ctx, DraftPoCInput{
		EngagementID: eng.ID, Language: PoCLanguageShell, Body: "echo v2", DraftedBy: "agent:conn-1", ReviseID: rec.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if next.ID == rec.ID || next.Status != PoCStatusDraft {
		t.Errorf("revised submitted = %+v, want a new draft id", next)
	}
	old, err := store.Get(ctx, rec.ID)
	if err != nil || old.Status != PoCStatusSuperseded {
		t.Errorf("superseded = %+v, %v", old, err)
	}
	if _, err := store.ResolveApproved(ctx, eng.ID, rec.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("ResolveApproved(superseded) = %v, want ErrNotFound", err)
	}
}

func TestPoCReject(t *testing.T) {
	t.Parallel()
	f := newRoEFixture(t)
	store := NewPoCArtifacts(f.pool)
	ctx := context.Background()
	eng := f.start(t, "poc-reject", EngagementPlanned)

	rec, err := store.Draft(ctx, draftPoCInput(eng.ID, "x"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Reject(ctx, RejectPoCInput{PoCID: rec.ID, ReviewedBy: "alice"}); err == nil {
		t.Error("rejecting a draft must fail")
	}
	if _, err := store.Submit(ctx, rec.ID, eng.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Reject(ctx, RejectPoCInput{PoCID: rec.ID}); err == nil || !strings.Contains(err.Error(), "reviewed_by") {
		t.Errorf("reject without reviewer = %v", err)
	}
	rej, err := store.Reject(ctx, RejectPoCInput{PoCID: rec.ID, ReviewedBy: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	if rej.Status != PoCStatusRejected || rej.ReviewedBy != "alice" || rej.ReviewedAt == nil {
		t.Errorf("rejected = %+v", rej)
	}
	if _, err := store.ResolveApproved(ctx, eng.ID, rec.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("ResolveApproved(rejected) = %v, want ErrNotFound", err)
	}
}

func TestPoCApproveSigned(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newSignoffFixture(t, "poc-approve")
	store := NewPoCArtifacts(f.pool)

	rec, err := store.Draft(ctx, draftPoCInput(f.eng.ID, "print('poc')"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Submit(ctx, rec.ID, f.eng.ID); err != nil {
		t.Fatal(err)
	}

	// Prepare with alice's key, sign, approve.
	prep, err := store.PrepareApprove(ctx, PrepareApproveInput{PoCID: rec.ID, Operator: "alice", KeyID: f.keyID})
	if err != nil {
		t.Fatalf("PrepareApprove: %v", err)
	}
	approved, err := store.ApproveSigned(ctx, ApproveSignedInput{
		PoCID: rec.ID, Envelope: mustSign(t, f.priv, prep.Statement), At: time.Now(),
	})
	if err != nil {
		t.Fatalf("ApproveSigned: %v", err)
	}
	if approved.Status != PoCStatusApproved || approved.ReviewedBy != "alice" || approved.SignoffID == nil {
		t.Errorf("approved = %+v", approved)
	}
	// The sign-off verifies, of the poc_approval kind.
	v := verifyOK(t, NewSignoffs(f.pool), *approved.SignoffID)
	if !v.Valid || v.Kind != SignoffKindPoCApproval {
		t.Errorf("approval verification = %v, kind %s", v.Failed(), v.Kind)
	}
	// Now it resolves, and only then.
	resolved, err := store.ResolveApproved(ctx, f.eng.ID, rec.ID)
	if err != nil || resolved.Status != PoCStatusApproved {
		t.Errorf("ResolveApproved(approved) = %+v, %v", resolved, err)
	}
}

func TestPoCApproveSignedRefusals(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for name, tc := range map[string]struct {
		env  func(t *testing.T, f signoffFixture, store *PoCArtifacts, rec PoCArtifact) attest.Envelope
		want error
	}{
		"an unknown key": {func(t *testing.T, f signoffFixture, store *PoCArtifacts, rec PoCArtifact) attest.Envelope {
			other, otherID := testSignerKey(9)
			prep, _ := store.PrepareApprove(ctx, PrepareApproveInput{PoCID: rec.ID, Operator: "alice", KeyID: f.keyID})
			s := prep.Statement
			s.KeyID = otherID
			return mustSign(t, other, s)
		}, ErrSignoffRefused},
		"a different body after signing": {func(t *testing.T, f signoffFixture, store *PoCArtifacts, rec PoCArtifact) attest.Envelope {
			prep, _ := store.PrepareApprove(ctx, PrepareApproveInput{PoCID: rec.ID, Operator: "alice", KeyID: f.keyID})
			env := mustSign(t, f.priv, prep.Statement)
			f.exec(t, `UPDATE harness.poc_artifacts SET body = 'edited', body_sha256 = '`+PoCBodyDigest("edited")+`' WHERE id = $1`, rec.ID)
			return env
		}, ErrSignoffStale},
		"the wrong kind": {func(t *testing.T, f signoffFixture, store *PoCArtifacts, rec PoCArtifact) attest.Envelope {
			prep, _ := store.PrepareApprove(ctx, PrepareApproveInput{PoCID: rec.ID, Operator: "alice", KeyID: f.keyID})
			s := prep.Statement
			s.Kind = SignoffKindRoE
			return mustSign(t, f.priv, s)
		}, ErrSignoffRefused},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newSignoffFixture(t, "poc-approve-refused")
			store := NewPoCArtifacts(f.pool)
			rec, err := store.Draft(ctx, draftPoCInput(f.eng.ID, "print('poc')"))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := store.Submit(ctx, rec.ID, f.eng.ID); err != nil {
				t.Fatal(err)
			}
			_, err = store.ApproveSigned(ctx, ApproveSignedInput{PoCID: rec.ID, Envelope: tc.env(t, f, store, rec), At: time.Now()})
			if !errors.Is(err, tc.want) {
				t.Fatalf("ApproveSigned = %v, want %v", err, tc.want)
			}
			if got, _ := store.Get(ctx, rec.ID); got.Status == PoCStatusApproved || got.SignoffID != nil {
				t.Errorf("a refused signature approved the PoC: %+v", got)
			}
		})
	}
}

func TestPoCApproveReplayTamper(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for name, sql := range map[string]string{
		"the body edited":   `UPDATE harness.poc_artifacts SET body = 'tampered' WHERE signoff_id = $1`,
		"the digest forged": `UPDATE harness.poc_artifacts SET body_sha256 = '` + strings.Repeat("0", 64) + `' WHERE signoff_id = $1`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newSignoffFixture(t, "poc-approve-tamper")
			store := NewPoCArtifacts(f.pool)
			rec, err := store.Draft(ctx, draftPoCInput(f.eng.ID, "print('poc')"))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := store.Submit(ctx, rec.ID, f.eng.ID); err != nil {
				t.Fatal(err)
			}
			prep, _ := store.PrepareApprove(ctx, PrepareApproveInput{PoCID: rec.ID, Operator: "alice", KeyID: f.keyID})
			approved, err := store.ApproveSigned(ctx, ApproveSignedInput{PoCID: rec.ID, Envelope: mustSign(t, f.priv, prep.Statement), At: time.Now()})
			if err != nil {
				t.Fatal(err)
			}
			f.exec(t, sql, *approved.SignoffID)
			v := verifyOK(t, NewSignoffs(f.pool), *approved.SignoffID)
			if !slices.Equal(v.Failed(), []string{CheckSubject}) {
				t.Errorf("failed checks = %v, want [subject]", v.Failed())
			}
		})
	}
}

// approvePoC drafts and signs a PoC through the store, returning the approved
// row with its sign-off attached.
func approvePoC(t *testing.T, f signoffFixture, store *PoCArtifacts, body string) PoCArtifact {
	t.Helper()
	ctx := context.Background()
	rec, err := store.Draft(ctx, draftPoCInput(f.eng.ID, body))
	if err != nil {
		t.Fatalf("Draft: %v", err)
	}
	if _, err := store.Submit(ctx, rec.ID, f.eng.ID); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	prep, err := store.PrepareApprove(ctx, PrepareApproveInput{PoCID: rec.ID, Operator: "alice", KeyID: f.keyID})
	if err != nil {
		t.Fatalf("PrepareApprove: %v", err)
	}
	approved, err := store.ApproveSigned(ctx, ApproveSignedInput{
		PoCID: rec.ID, Envelope: mustSign(t, f.priv, prep.Statement), At: time.Now(),
	})
	if err != nil {
		t.Fatalf("ApproveSigned: %v", err)
	}
	return approved
}

func TestVerifyPoCApproval(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("the signed row verifies", func(t *testing.T) {
		t.Parallel()
		f := newSignoffFixture(t, "poc-verify-ok")
		store := NewPoCArtifacts(f.pool)
		approved := approvePoC(t, f, store, "print('approved')")
		if err := NewSignoffs(f.pool).VerifyPoCApproval(ctx, *approved.SignoffID, approved.ID, approved.Body); err != nil {
			t.Errorf("VerifyPoCApproval(signed row) = %v, want nil", err)
		}
	})

	t.Run("a consistently re-hashed body edit is refused", func(t *testing.T) {
		t.Parallel()
		f := newSignoffFixture(t, "poc-verify-edit")
		store := NewPoCArtifacts(f.pool)
		approved := approvePoC(t, f, store, "print('approved')")
		edited := "print('tampered')"
		// Edit the body and its digest together, leaving signoff_id in place, so
		// the row is internally consistent and only the signature can refuse it.
		f.exec(t, `UPDATE harness.poc_artifacts SET body = $2, body_sha256 = $3 WHERE id = $1`,
			approved.ID, edited, PoCBodyDigest(edited))
		if got, err := store.Get(ctx, approved.ID); err != nil || got.SignoffID == nil || *got.SignoffID != *approved.SignoffID {
			t.Fatalf("the edit moved the sign-off: %+v, %v", got, err)
		}
		err := NewSignoffs(f.pool).VerifyPoCApproval(ctx, *approved.SignoffID, approved.ID, edited)
		if err == nil || !strings.Contains(err.Error(), "did not verify") {
			t.Errorf("VerifyPoCApproval(consistently edited body) = %v, want a failed-verification refusal", err)
		}
	})

	t.Run("a sign-off for another PoC is refused", func(t *testing.T) {
		t.Parallel()
		f := newSignoffFixture(t, "poc-verify-other")
		store := NewPoCArtifacts(f.pool)
		a := approvePoC(t, f, store, "print('a')")
		b := approvePoC(t, f, store, "print('b')")
		// B's sign-off is intact and valid, but it names B, not A: the explicit
		// subject comparison must refuse it however Verify recomputed the row.
		err := NewSignoffs(f.pool).VerifyPoCApproval(ctx, *b.SignoffID, a.ID, a.Body)
		if err == nil || !strings.Contains(err.Error(), "covers PoC") {
			t.Errorf("VerifyPoCApproval(other PoC's sign-off) = %v, want a subject-mismatch refusal", err)
		}
	})

	t.Run("a repointed signoff_id is refused", func(t *testing.T) {
		t.Parallel()
		f := newSignoffFixture(t, "poc-verify-repoint")
		store := NewPoCArtifacts(f.pool)
		a := approvePoC(t, f, store, "print('a')")
		b := approvePoC(t, f, store, "print('b')")
		// signoff_id is UNIQUE: free it from b (superseding b) before pointing a
		// at it, which is the row state a tampered database would present.
		f.exec(t, `UPDATE harness.poc_artifacts SET status = $2, signoff_id = NULL WHERE id = $1`, b.ID, PoCStatusSuperseded)
		f.exec(t, `UPDATE harness.poc_artifacts SET signoff_id = $2 WHERE id = $1`, a.ID, *b.SignoffID)
		err := NewSignoffs(f.pool).VerifyPoCApproval(ctx, *b.SignoffID, a.ID, a.Body)
		if err == nil {
			t.Error("VerifyPoCApproval(repointed signoff_id) = nil, want a refusal")
		}
	})

	t.Run("a sign-off of another kind is refused", func(t *testing.T) {
		t.Parallel()
		f := newSignoffFixture(t, "poc-verify-kind")
		store := NewPoCArtifacts(f.pool)
		approved := approvePoC(t, f, store, "print('approved')")
		roeSignoff := f.signedRoE(t)
		f.exec(t, `UPDATE harness.poc_artifacts SET signoff_id = $2 WHERE id = $1`, approved.ID, roeSignoff)
		err := NewSignoffs(f.pool).VerifyPoCApproval(ctx, roeSignoff, approved.ID, approved.Body)
		if err == nil || !strings.Contains(err.Error(), "not a \"poc_approval\"") {
			t.Errorf("VerifyPoCApproval(an RoE sign-off) = %v, want a wrong-kind refusal", err)
		}
	})

	t.Run("an absent sign-off is refused", func(t *testing.T) {
		t.Parallel()
		f := newSignoffFixture(t, "poc-verify-absent")
		store := NewPoCArtifacts(f.pool)
		approved := approvePoC(t, f, store, "print('approved')")
		if err := NewSignoffs(f.pool).VerifyPoCApproval(ctx, 999999, approved.ID, approved.Body); err == nil {
			t.Error("VerifyPoCApproval(absent sign-off) = nil, want a refusal")
		}
	})
}

func TestPoCBodyCapAndLanguage(t *testing.T) {
	t.Parallel()
	f := newRoEFixture(t)
	store := NewPoCArtifacts(f.pool)
	ctx := context.Background()
	eng := f.start(t, "poc-cap", EngagementPlanned)

	big := strings.Repeat("x", maxPoCBodyBytes+1)
	if _, err := store.Draft(ctx, DraftPoCInput{
		EngagementID: eng.ID, Language: PoCLanguagePython, Body: big, DraftedBy: "agent:conn-1",
	}); err == nil || !strings.Contains(err.Error(), "cap") {
		t.Errorf("over-cap body = %v, want a cap refusal", err)
	}
	// At the cap is fine.
	if _, err := store.Draft(ctx, DraftPoCInput{
		EngagementID: eng.ID, Language: PoCLanguagePython, Body: strings.Repeat("x", maxPoCBodyBytes), DraftedBy: "agent:conn-1",
	}); err != nil {
		t.Errorf("body at the cap = %v, want ok", err)
	}
	// An unsupported language names what the sandbox may run.
	if _, err := store.Draft(ctx, DraftPoCInput{
		EngagementID: eng.ID, Language: "ruby", Body: "puts 1", DraftedBy: "agent:conn-1",
	}); err == nil || !strings.Contains(err.Error(), "language") || !strings.Contains(err.Error(), "python, sh, c, go") {
		t.Errorf("unsupported language = %v, want a language refusal naming the supported set", err)
	}
}

func TestPoCResolveCrossEngagement(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newSignoffFixture(t, "poc-xeng")
	store := NewPoCArtifacts(f.pool)
	other := f.start(t, "poc-xeng-other", EngagementPlanned)

	rec, err := store.Draft(ctx, draftPoCInput(f.eng.ID, "print('poc')"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Submit(ctx, rec.ID, f.eng.ID); err != nil {
		t.Fatal(err)
	}
	prep, _ := store.PrepareApprove(ctx, PrepareApproveInput{PoCID: rec.ID, Operator: "alice", KeyID: f.keyID})
	if _, err := store.ApproveSigned(ctx, ApproveSignedInput{PoCID: rec.ID, Envelope: mustSign(t, f.priv, prep.Statement), At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	// The right engagement resolves.
	if _, err := store.ResolveApproved(ctx, f.eng.ID, rec.ID); err != nil {
		t.Fatalf("resolve on its own engagement = %v", err)
	}
	// Another engagement cannot run it.
	if _, err := store.ResolveApproved(ctx, other.ID, rec.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("cross-engagement resolve = %v, want ErrNotFound", err)
	}
}

func TestPoCApproveRecordsEvidence(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newSignoffFixture(t, "poc-evidence")
	store := NewPoCArtifacts(f.pool)
	body := "print('poc')"

	rec, err := store.Draft(ctx, draftPoCInput(f.eng.ID, body))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Submit(ctx, rec.ID, f.eng.ID); err != nil {
		t.Fatal(err)
	}
	prep, _ := store.PrepareApprove(ctx, PrepareApproveInput{PoCID: rec.ID, Operator: "alice", KeyID: f.keyID})
	blob := &EvidenceBlob{SHA256: PoCBodyDigest(body), Bytes: int64(len(body)), MediaType: "application/octet-stream"}
	if _, err := store.ApproveSigned(ctx, ApproveSignedInput{
		PoCID: rec.ID, Envelope: mustSign(t, f.priv, prep.Statement), At: time.Now(), Evidence: blob,
	}); err != nil {
		t.Fatal(err)
	}

	// The evidence index cites the approved artifact's body, from its row.
	entries, err := NewEvidenceIndex(f.pool).ForEngagement(ctx, f.eng.ID, 50)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range entries {
		if e.Kind == EvidenceKindPoC && e.RefTable == EvidenceRefPoCArtifacts && e.RefID == strconv.FormatInt(rec.ID, 10) && e.SHA256 == PoCBodyDigest(body) {
			found = true
		}
	}
	if !found {
		t.Errorf("no poc evidence ref for PoC %d: %+v", rec.ID, entries)
	}
	// The blob itself is recorded too.
	if cited, ok, err := NewEvidenceIndex(f.pool).Cited(ctx, PoCBodyDigest(body)); err != nil || !ok || cited.Bytes != int64(len(body)) {
		t.Errorf("evidence blob = %+v, %v, %v", cited, ok, err)
	}
}
