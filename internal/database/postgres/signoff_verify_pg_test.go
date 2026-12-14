package postgres

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// signedRoE signs the fixture's draft and returns the stored sign-off id.
func (f signoffFixture) signedRoE(t *testing.T) int64 {
	t.Helper()
	out, err := f.submit(mustSign(t, f.priv, f.prepare(t).Statement))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return out.Signoff.ID
}

func verifyOK(t *testing.T, s *Signoffs, id int64) SignoffVerification {
	t.Helper()
	v, err := s.Verify(context.Background(), id)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	return v
}

func TestSignoffVerifyGenuine(t *testing.T) {
	t.Parallel()
	f := newSignoffFixture(t, "verify-ok")
	id := f.signedRoE(t)
	s := NewSignoffs(f.pool)
	v := verifyOK(t, s, id)
	if !v.Valid || v.Kind != SignoffKindRoE || len(v.Checks) != 7 {
		t.Fatalf("genuine sign-off = %+v", v)
	}
	for _, c := range v.Checks {
		if !c.OK {
			t.Errorf("check %s failed: %s", c.Name, c.Detail)
		}
	}

	// Revoking the key later does not undo the signature.
	if err := f.ops.RevokeKey(context.Background(), f.keyID, "rotated", nil); err != nil {
		t.Fatal(err)
	}
	if v := verifyOK(t, s, id); !v.Valid {
		t.Errorf("a later revocation invalidated the sign-off: %v", v.Failed())
	}
	if _, err := s.Verify(context.Background(), 999999); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown sign-off = %v, want ErrNotFound", err)
	}
	var nilStore *Signoffs
	if _, err := nilStore.Verify(context.Background(), id); err == nil {
		t.Error("nil store verified")
	}
	if _, err := nilStore.VerifyAll(context.Background()); err == nil {
		t.Error("nil store verified all")
	}
}

func TestSignoffVerifyNamesWhatWasAltered(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		tamper func(*testing.T, signoffFixture, int64)
		failed []string
	}{
		"the RoE document": {func(t *testing.T, f signoffFixture, id int64) {
			f.exec(t, `UPDATE harness.roe_documents SET document = '{"scope":{"hostnames":["evil.example.com"]}}' WHERE signoff_id = $1`, id)
		}, []string{CheckSubject}},
		"the stored statement": {func(t *testing.T, f signoffFixture, id int64) {
			f.exec(t, `UPDATE harness.signoffs SET statement = convert_to(replace(convert_from(statement, 'UTF8'),
				'"engagement_id":', '"engagement_id":1'), 'UTF8') WHERE id = $1`, id)
		}, []string{CheckStatementDigest, CheckEnvelope}},
		"the signature": {func(t *testing.T, f signoffFixture, id int64) {
			// Flip every bit of the first byte: setting it to a fixed value leaves a
			// signature that already starts with that byte unaltered.
			f.exec(t, `UPDATE harness.signoffs SET envelope = jsonb_set(envelope, '{signatures,0,sig}',
				to_jsonb(encode(set_byte(decode(envelope->'signatures'->0->>'sig', 'base64'), 0,
					get_byte(decode(envelope->'signatures'->0->>'sig', 'base64'), 0) # 255), 'base64'))) WHERE id = $1`, id)
		}, []string{CheckSignature}},
		"the recorded statement digest": {func(t *testing.T, f signoffFixture, id int64) {
			f.exec(t, `UPDATE harness.signoffs SET statement_sha256 = repeat('0', 64) WHERE id = $1`, id)
		}, []string{CheckStatementDigest}},
		"the recorded key": {func(t *testing.T, f signoffFixture, id int64) {
			f.exec(t, `UPDATE harness.signoffs SET key_id = 'not-a-key' WHERE id = $1`, id)
		}, []string{CheckSignature, CheckKeyState, CheckRecord}},
		"the anchor row": {func(t *testing.T, f signoffFixture, id int64) {
			f.exec(t, `UPDATE harness.activity_events SET hash = repeat('f', 64)
				WHERE id = (SELECT chain_row_id FROM harness.signoffs WHERE id = $1)`, id)
		}, []string{CheckChainAnchor}},
		"a key compromised before signing": {func(t *testing.T, f signoffFixture, _ int64) {
			since := time.Now().Add(-time.Hour)
			if err := f.ops.RevokeKey(context.Background(), f.keyID, "stolen laptop", &since); err != nil {
				t.Fatal(err)
			}
		}, []string{CheckKeyState}},
		"an operator disabled before signing": {func(t *testing.T, f signoffFixture, id int64) {
			f.exec(t, `UPDATE harness.operators SET disabled_at = now() - interval '1 hour'
				WHERE id = (SELECT operator_id FROM harness.signoffs WHERE id = $1)`, id)
		}, []string{CheckKeyState}},
		"the link to the RoE": {func(t *testing.T, f signoffFixture, id int64) {
			f.exec(t, `UPDATE harness.roe_documents SET signoff_id = NULL WHERE signoff_id = $1`, id)
		}, []string{CheckSubject}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newSignoffFixture(t, "tamper")
			id := f.signedRoE(t)
			tc.tamper(t, f, id)
			v := verifyOK(t, NewSignoffs(f.pool), id)
			if v.Valid || !slices.Equal(v.Failed(), tc.failed) {
				t.Errorf("failed checks = %v, want %v", v.Failed(), tc.failed)
			}
			for _, c := range v.Checks {
				if !c.OK && c.Detail == "" {
					t.Errorf("check %s failed without saying why", c.Name)
				}
			}
		})
	}
}

func (f signoffFixture) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	tag, err := f.pool.Exec(context.Background(), sql, args...)
	if err != nil {
		t.Fatalf("tamper: %v", err)
	}
	if tag.RowsAffected() == 0 {
		t.Fatal("tamper changed nothing")
	}
}

func TestSignoffVerifyRoEAuthorizationReplaced(t *testing.T) {
	t.Parallel()
	f := newSignoffFixture(t, "authz-swap")
	ctx := context.Background()
	first, _, err := f.auths.Create(ctx, CreateAuthorizationInput{Title: "t", ClientName: "c", Document: []byte("first"), AttestedBy: "op"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.engs.SetAuthorization(ctx, f.eng.ID, first.ID, nil); err != nil {
		t.Fatal(err)
	}
	id := f.signedRoE(t)
	second, _, err := f.auths.Create(ctx, CreateAuthorizationInput{Title: "t2", ClientName: "c", Document: []byte("second"), AttestedBy: "op"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.engs.SetAuthorization(ctx, f.eng.ID, second.ID, nil); err != nil {
		t.Fatal(err)
	}
	s := NewSignoffs(f.pool)
	if v := verifyOK(t, s, id); !v.Valid {
		t.Fatalf("a later authorization swap invalidated the sign-off: %v", v.Checks)
	}
	// The authorization the statement names must stay intact.
	f.exec(t, `UPDATE harness.authorizations SET document = 'forged' WHERE id = $1`, first.ID)
	if v := verifyOK(t, s, id); !slices.Equal(v.Failed(), []string{CheckSubject}) {
		t.Errorf("failed checks = %v, want [subject]", v.Failed())
	}
	f.exec(t, `DELETE FROM harness.authorizations WHERE id = $1`, first.ID)
	if v := verifyOK(t, s, id); !slices.Equal(v.Failed(), []string{CheckSubject}) {
		t.Errorf("after deleting the signed authorization: %v, want [subject]", v.Failed())
	}
}

func TestSignoffVerifyAuthorizationAndAll(t *testing.T) {
	t.Parallel()
	f := newAuthSignFixture(t)
	ctx := context.Background()
	doc := []byte("%PDF attested by signature")
	env := mustSign(t, f.priv, f.prepared(t, doc).Statement)
	rec, _, err := f.create(doc, "Acme", &env)
	if err != nil {
		t.Fatal(err)
	}
	s := NewSignoffs(f.pool)
	if v := verifyOK(t, s, *rec.SignoffID); !v.Valid || v.Kind != SignoffKindAuthorization {
		t.Fatalf("genuine authorization sign-off = %+v", v)
	}
	all, err := s.VerifyAll(ctx)
	if err != nil || !all.Valid || all.Checked != 1 || len(all.Invalid) != 0 {
		t.Fatalf("VerifyAll = %+v, %v", all, err)
	}

	if _, err := f.pool.Exec(ctx, `UPDATE harness.authorizations SET document = 'swapped' WHERE id = $1`, rec.ID); err != nil {
		t.Fatal(err)
	}
	v := verifyOK(t, s, *rec.SignoffID)
	if !slices.Equal(v.Failed(), []string{CheckSubject}) || !strings.HasPrefix(v.Checks[5].Detail, "document_sha256: signed ") {
		t.Errorf("after swapping the document: failed %v, subject %q", v.Failed(), v.Checks[5].Detail)
	}
	all, err = s.VerifyAll(ctx)
	if err != nil || all.Valid || len(all.Invalid) != 1 || all.Invalid[0].ID != *rec.SignoffID ||
		!slices.Equal(all.Invalid[0].Failed, []string{CheckSubject}) {
		t.Errorf("VerifyAll after tampering = %+v, %v", all, err)
	}
}

// VerifyAll counts the sign-offs' chain anchors and the ones that no longer
// match the chain.
func TestVerifyAllSummarisesAnchors(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newSignoffFixture(t, "anchors")
	id := f.signedRoE(t)
	var anchor int64
	if err := f.pool.QueryRow(ctx, `SELECT chain_row_id FROM harness.signoffs WHERE id = $1`, id).Scan(&anchor); err != nil {
		t.Fatal(err)
	}
	s := NewSignoffs(f.pool)
	all, err := s.VerifyAll(ctx)
	if err != nil || all.Anchors != (AnchorStatus{Count: 1, LatestRowID: anchor}) {
		t.Fatalf("anchors = %+v, %v", all.Anchors, err)
	}
	f.exec(t, `UPDATE harness.activity_events SET hash = repeat('f', 64) WHERE id = $1`, anchor)
	if all, err = s.VerifyAll(ctx); err != nil || all.Anchors.Broken != 1 {
		t.Errorf("anchors after altering the anchor row = %+v, %v", all.Anchors, err)
	}
}
