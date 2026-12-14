package postgres

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"tester-harness/internal/attest"
)

type authSignFixture struct {
	auths *Authorizations
	ops   *Operators
	pool  *Pool
	keyID string
	priv  ed25519.PrivateKey
}

func newAuthSignFixture(t *testing.T) authSignFixture {
	t.Helper()
	pool := newTestPool(t)
	f := authSignFixture{auths: NewAuthorizations(pool), ops: NewOperators(pool), pool: pool}
	op, err := f.ops.Create(context.Background(), "alice", "")
	if err != nil {
		t.Fatal(err)
	}
	f.priv, f.keyID = testSignerKey(1)
	if _, err := f.ops.EnrolKey(context.Background(), op.ID, "ed25519", f.priv.Public().(ed25519.PublicKey), f.keyID, "", nil); err != nil {
		t.Fatal(err)
	}
	return f
}

func digestOf(doc []byte) string {
	sum := sha256.Sum256(doc)
	return hex.EncodeToString(sum[:])
}

var (
	authFrom  = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	authUntil = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
)

// prepared is the statement for doc from "Acme" over the fixture window.
func (f authSignFixture) prepared(t *testing.T, doc []byte) PreparedSignoff {
	t.Helper()
	from, until := authFrom, authUntil
	p, err := f.auths.PrepareSignoff(context.Background(), PrepareAuthorizationSignoffInput{
		Operator: "alice", KeyID: f.keyID, Attestation: "checked against the signed contract",
		DocumentSHA256: digestOf(doc), ClientName: "Acme", ValidFrom: &from, ValidUntil: &until,
	})
	if err != nil {
		t.Fatalf("PrepareSignoff: %v", err)
	}
	return p
}

func (f authSignFixture) create(doc []byte, client string, env *attest.Envelope) (Authorization, bool, error) {
	from, until := authFrom, authUntil
	return f.auths.Create(context.Background(), CreateAuthorizationInput{
		Title: "MSA", ClientName: client, Document: doc, ValidFrom: &from, ValidUntil: &until,
		Envelope: env, RequireSignature: true,
	})
}

func (f authSignFixture) signoffCount(t *testing.T) int {
	t.Helper()
	var n int
	if err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM harness.signoffs`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestAuthorizationSignedAttestation(t *testing.T) {
	t.Parallel()
	f := newAuthSignFixture(t)
	ctx := context.Background()
	doc := []byte("%PDF signed master services agreement")

	if _, _, err := f.auths.Create(ctx, CreateAuthorizationInput{
		Title: "MSA", ClientName: "Acme", Document: doc, AttestedBy: "op", RequireSignature: true,
	}); !errors.Is(err, ErrSignoffRefused) {
		t.Fatalf("typed attestation under RequireSignature = %v, want ErrSignoffRefused", err)
	}

	p := f.prepared(t, doc)
	if p.Statement.Kind != SignoffKindAuthorization || p.Statement.EngagementID != 0 || !strings.Contains(p.Summary, "Acme") {
		t.Fatalf("prepared = %+v, summary %q", p.Statement, p.Summary)
	}
	env := mustSign(t, f.priv, p.Statement)
	rec, created, err := f.create(doc, "Acme", &env)
	if err != nil || !created {
		t.Fatalf("Create signed = %+v, %v, %v", rec, created, err)
	}
	if rec.Assurance != AssuranceSigned || rec.SignoffID == nil || rec.KeyID != f.keyID || rec.AttestedBy != "alice" ||
		rec.Attestation != "checked against the signed contract" || rec.DocumentSHA256 != digestOf(doc) {
		t.Errorf("signed authorization = %+v", rec)
	}
	sf, err := NewSignoffs(f.pool).Get(ctx, *rec.SignoffID)
	if err != nil || sf.Kind != SignoffKindAuthorization || sf.EngagementID != nil || string(sf.Statement) != string(p.Canonical) {
		t.Errorf("stored signoff = %+v, %v", sf, err)
	}
	if got, err := f.auths.Get(ctx, rec.ID); err != nil || got.Assurance != AssuranceSigned || got.KeyID != f.keyID {
		t.Errorf("Get = %+v, %v", got, err)
	}

	// The same document again keeps the first record and stores no second signature.
	again := mustSign(t, f.priv, f.prepared(t, doc).Statement)
	if dup, created, err := f.create(doc, "Acme", &again); err != nil || created || dup.ID != rec.ID {
		t.Errorf("re-record = %+v, %v, %v", dup, created, err)
	}
	if n := f.signoffCount(t); n != 1 {
		t.Errorf("signoffs after a duplicate = %d, want 1", n)
	}

	legacy, _, err := f.auths.Create(ctx, CreateAuthorizationInput{Title: "SOW", ClientName: "Acme", Document: []byte("sow"), AttestedBy: "op"})
	if err != nil || legacy.Assurance != AssuranceAttested || legacy.SignoffID != nil {
		t.Errorf("typed attestation = %+v, %v", legacy, err)
	}
}

func TestAuthorizationSignedAttestationRefusals(t *testing.T) {
	t.Parallel()
	doc := []byte("%PDF the document the operator read")
	for name, tc := range map[string]struct {
		upload []byte
		client string
		env    func(*testing.T, authSignFixture) attest.Envelope
		want   error
	}{
		"different bytes uploaded": {[]byte("%PDF a different document"), "Acme", func(t *testing.T, f authSignFixture) attest.Envelope {
			return mustSign(t, f.priv, f.prepared(t, doc).Statement)
		}, ErrSignoffStale},
		"another client recorded": {doc, "Globex", func(t *testing.T, f authSignFixture) attest.Envelope {
			return mustSign(t, f.priv, f.prepared(t, doc).Statement)
		}, ErrSignoffStale},
		"an RoE statement": {doc, "Acme", func(t *testing.T, f authSignFixture) attest.Envelope {
			s := f.prepared(t, doc).Statement
			s.Kind = SignoffKindRoE
			return mustSign(t, f.priv, s)
		}, ErrSignoffRefused},
		"an engagement-bound statement": {doc, "Acme", func(t *testing.T, f authSignFixture) attest.Envelope {
			s := f.prepared(t, doc).Statement
			s.EngagementID = 7
			return mustSign(t, f.priv, s)
		}, ErrSignoffRefused},
		"an unknown key": {doc, "Acme", func(t *testing.T, f authSignFixture) attest.Envelope {
			other, otherID := testSignerKey(9)
			s := f.prepared(t, doc).Statement
			s.KeyID = otherID
			return mustSign(t, other, s)
		}, ErrSignoffRefused},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newAuthSignFixture(t)
			env := tc.env(t, f)
			if _, _, err := f.create(tc.upload, tc.client, &env); !errors.Is(err, tc.want) {
				t.Fatalf("Create = %v, want %v", err, tc.want)
			}
			if n := f.signoffCount(t); n != 0 {
				t.Errorf("a refused attestation stored %d signoffs", n)
			}
			if list, _ := f.auths.List(context.Background(), 10); len(list) != 0 {
				t.Errorf("a refused attestation recorded %d authorizations", len(list))
			}
		})
	}
}

func TestAuthorizationPrepareSignoffRefusals(t *testing.T) {
	t.Parallel()
	f := newAuthSignFixture(t)
	ctx := context.Background()
	good := PrepareAuthorizationSignoffInput{Operator: "alice", KeyID: f.keyID, Attestation: "ok", DocumentSHA256: digestOf([]byte("d")), ClientName: "Acme"}
	later, earlier := authUntil, authFrom
	for name, tc := range map[string]struct {
		mut  func(*PrepareAuthorizationSignoffInput)
		want error
	}{
		"digest not hex":   {func(in *PrepareAuthorizationSignoffInput) { in.DocumentSHA256 = "xyz" }, nil},
		"no client":        {func(in *PrepareAuthorizationSignoffInput) { in.ClientName = " " }, nil},
		"inverted window":  {func(in *PrepareAuthorizationSignoffInput) { in.ValidFrom, in.ValidUntil = &later, &earlier }, nil},
		"no attestation":   {func(in *PrepareAuthorizationSignoffInput) { in.Attestation = "" }, nil},
		"unknown key":      {func(in *PrepareAuthorizationSignoffInput) { in.KeyID = "nope" }, ErrSignoffRefused},
		"another operator": {func(in *PrepareAuthorizationSignoffInput) { in.Operator = "bob" }, ErrSignoffRefused},
	} {
		in := good
		tc.mut(&in)
		_, err := f.auths.PrepareSignoff(ctx, in)
		if err == nil || (tc.want != nil && !errors.Is(err, tc.want)) {
			t.Errorf("%s: PrepareSignoff = %v, want %v", name, err, tc.want)
		}
	}
	upper := good
	upper.DocumentSHA256 = strings.ToUpper(good.DocumentSHA256)
	if p, err := f.auths.PrepareSignoff(ctx, upper); err != nil || !strings.Contains(string(p.Canonical), good.DocumentSHA256) {
		t.Errorf("an upper-case digest is not normalised: %v", err)
	}
	var nilStore *Authorizations
	if _, err := nilStore.PrepareSignoff(ctx, good); err == nil {
		t.Error("nil store prepared a statement")
	}
}

func TestAuthorizationAssuranceOnEngagement(t *testing.T) {
	t.Parallel()
	f := newAuthSignFixture(t)
	ctx := context.Background()
	doc := []byte("%PDF engagement authorization")
	env := mustSign(t, f.priv, f.prepared(t, doc).Statement)
	rec, _, err := f.create(doc, "Acme", &env)
	if err != nil {
		t.Fatal(err)
	}
	engs := NewEngagements(f.pool)
	engs.SetTargets(NewTargets(f.pool))
	eng, err := engs.Start(ctx, Engagement{Name: "authz", Target: "app.example.com", AuthorizationID: &rec.ID})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := f.auths.ForEngagement(ctx, eng.ID); err != nil || got.Assurance != AssuranceSigned || got.KeyID != f.keyID {
		t.Errorf("ForEngagement = %+v, %v", got, err)
	}
}
