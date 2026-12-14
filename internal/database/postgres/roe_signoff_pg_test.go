package postgres

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"tester-harness/internal/attest"
)

func testSignerKey(seed byte) (ed25519.PrivateKey, string) {
	priv := ed25519.NewKeyFromSeed([]byte(strings.Repeat(string(rune('a'+seed)), ed25519.SeedSize)))
	return priv, attest.KeyID(priv.Public().(ed25519.PublicKey))
}

type signoffFixture struct {
	roeFixture
	ops   *Operators
	acts  *ActivityEvents
	eng   Engagement
	op    Operator
	keyID string
	priv  ed25519.PrivateKey
}

// newSignoffFixture is a planned engagement with a signable draft, an operator
// "alice" with one enrolled key, and a sealed audit chain.
func newSignoffFixture(t *testing.T, name string) signoffFixture {
	t.Helper()
	ctx := context.Background()
	f := signoffFixture{roeFixture: newRoEFixture(t)}
	f.ops, f.acts = NewOperators(f.pool), NewActivityEvents(f.pool)
	f.eng = f.start(t, name, EngagementPlanned)
	if _, err := f.roes.SaveDraft(ctx, f.eng.ID, json.RawMessage(signableRoE), "", "agent"); err != nil {
		t.Fatal(err)
	}
	f.op, f.keyID, f.priv = f.enrol(t, "alice", 1)
	f.seal(t)
	return f
}

func (f signoffFixture) enrol(t *testing.T, handle string, seed byte) (Operator, string, ed25519.PrivateKey) {
	t.Helper()
	ctx := context.Background()
	op, err := f.ops.Create(ctx, handle, "")
	if err != nil {
		t.Fatal(err)
	}
	priv, keyID := testSignerKey(seed)
	if _, err := f.ops.EnrolKey(ctx, op.ID, "ed25519", priv.Public().(ed25519.PublicKey), keyID, "", nil); err != nil {
		t.Fatal(err)
	}
	return op, keyID, priv
}

// seal appends an audit event and seals the chain.
func (f signoffFixture) seal(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	if err := f.acts.Insert(ctx, ActivityEventInsert{EventType: "note", Source: "operator", Title: "history"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.acts.SealChain(ctx, 0); err != nil {
		t.Fatal(err)
	}
}

func (f signoffFixture) prepare(t *testing.T) PreparedSignoff {
	t.Helper()
	p, err := f.roes.PrepareSignoff(context.Background(), PrepareRoESignoffInput{
		EngagementID: f.eng.ID, Operator: "alice", KeyID: f.keyID, Attestation: "reviewed with the client",
	})
	if err != nil {
		t.Fatalf("PrepareSignoff: %v", err)
	}
	return p
}

func (f signoffFixture) submit(env attest.Envelope) (SignedRoE, error) {
	return f.roes.Sign(context.Background(), SignRoEInput{EngagementID: f.eng.ID, Envelope: &env, RequireSignature: true})
}

func mustSign(t *testing.T, priv ed25519.PrivateKey, s attest.Statement) attest.Envelope {
	t.Helper()
	env, err := attest.Sign(priv, s)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

// assertNothingSigned checks a refused sign-off left no trace.
func (f signoffFixture) assertNothingSigned(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	e, err := f.engs.Get(ctx, f.eng.ID)
	if err != nil || e.Status != EngagementPlanned {
		t.Errorf("engagement after a refused sign-off = %s, %v; want planned", e.Status, err)
	}
	if _, err := f.roes.Draft(ctx, f.eng.ID); err != nil {
		t.Errorf("the draft is gone after a refused sign-off: %v", err)
	}
	if list, err := NewSignoffs(f.pool).ListForEngagement(ctx, f.eng.ID); err != nil || len(list) != 0 {
		t.Errorf("signoffs after a refused sign-off = %d, %v", len(list), err)
	}
}

func TestRoESignoffSignedActivates(t *testing.T) {
	t.Parallel()
	f := newSignoffFixture(t, "signed")
	ctx := context.Background()
	p := f.prepare(t)

	s := p.Statement
	if s.Kind != SignoffKindRoE || s.Operator != "alice" || s.KeyID != f.keyID || s.EngagementID != f.eng.ID || s.ChainRowID == 0 || s.ChainHead == "" {
		t.Fatalf("prepared statement = %+v", s)
	}
	if sum := sha256.Sum256(p.Canonical); hex.EncodeToString(sum[:]) != p.SHA256 || !strings.Contains(p.Summary, "alice") {
		t.Errorf("prepared = sha %s, summary %q", p.SHA256, p.Summary)
	}

	// A legacy attested sign-off is refused when signatures are required.
	_, err := f.roes.Sign(ctx, SignRoEInput{EngagementID: f.eng.ID, SignedBy: "alice", Attestation: "ok", RequireSignature: true})
	if !errors.Is(err, ErrSignoffRefused) {
		t.Fatalf("attested under RequireSignature = %v, want ErrSignoffRefused", err)
	}
	f.assertNothingSigned(t)

	env := mustSign(t, f.priv, s)
	out, err := f.submit(env)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	r := out.RoE
	if r.Assurance != AssuranceSigned || r.SignoffID == nil || r.KeyID != f.keyID || r.SignedBy != "alice" || r.Attestation != "reviewed with the client" {
		t.Errorf("signed RoE = %+v", r)
	}
	if !out.Activated || out.Engagement.Status != EngagementInProgress {
		t.Errorf("outcome = activated %v, status %s", out.Activated, out.Engagement.Status)
	}
	sf := out.Signoff
	if sf == nil || sf.ID != *r.SignoffID || string(sf.Statement) != string(p.Canonical) || sf.StatementSHA256 != p.SHA256 ||
		sf.OperatorID != f.op.ID || sf.ChainRowID == nil || *sf.ChainRowID != s.ChainRowID || sf.ChainHead != s.ChainHead {
		t.Errorf("stored signoff = %+v", sf)
	}
	if cur, err := f.roes.Current(ctx, f.eng.ID); err != nil || cur.Assurance != AssuranceSigned || cur.KeyID != f.keyID {
		t.Errorf("Current = %+v, %v", cur, err)
	}
	if e, err := f.engs.Get(ctx, f.eng.ID); err != nil || e.CurrentRoEID == nil || *e.CurrentRoEID != r.ID ||
		e.CurrentSignoffID == nil || *e.CurrentSignoffID != *r.SignoffID {
		t.Errorf("engagement names RoE %v / signoff %v, want %d / %d (%v)", e.CurrentRoEID, e.CurrentSignoffID, r.ID, *r.SignoffID, err)
	}

	// Replaying the envelope signs nothing more: the draft it named is gone,
	// and a new draft is a different subject.
	if _, err := f.submit(env); !errors.Is(err, ErrNotFound) {
		t.Errorf("replay with no draft = %v, want ErrNotFound", err)
	}
	if _, err := f.roes.SaveDraft(ctx, f.eng.ID, json.RawMessage(signableRoE), "", "agent"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.submit(env); !errors.Is(err, ErrSignoffStale) {
		t.Errorf("replay onto a new draft = %v, want ErrSignoffStale", err)
	}
	if list, _ := NewSignoffs(f.pool).ListForEngagement(ctx, f.eng.ID); len(list) != 1 {
		t.Errorf("signoffs = %d, want 1", len(list))
	}
}

func TestRoESignoffAttestedStillWorks(t *testing.T) {
	t.Parallel()
	f := newSignoffFixture(t, "attested")
	out, err := f.roes.Sign(context.Background(), SignRoEInput{EngagementID: f.eng.ID, SignedBy: "op", Attestation: "ok"})
	if err != nil {
		t.Fatal(err)
	}
	if out.RoE.Assurance != AssuranceAttested || out.RoE.SignoffID != nil || out.RoE.KeyID != "" || out.Signoff != nil {
		t.Errorf("attested sign-off = %+v, signoff %+v", out.RoE, out.Signoff)
	}
	if d, err := f.roes.SaveDraft(context.Background(), f.eng.ID, json.RawMessage(signableRoE), "", "agent"); err != nil || d.Assurance != "" {
		t.Errorf("a draft has an assurance level: %+v, %v", d, err)
	}
}

func TestRoESignoffRefusals(t *testing.T) {
	t.Parallel()
	edit := func(mut func(*attest.Statement)) func(*testing.T, signoffFixture) attest.Envelope {
		return func(t *testing.T, f signoffFixture) attest.Envelope {
			s := f.prepare(t).Statement
			mut(&s)
			return mustSign(t, f.priv, s)
		}
	}
	subject := func(mut func(*RoESubject)) func(*testing.T, signoffFixture) attest.Envelope {
		return edit(func(s *attest.Statement) {
			var sub RoESubject
			_ = json.Unmarshal(s.Subject, &sub)
			mut(&sub)
			s.Subject, _ = json.Marshal(sub)
		})
	}
	cases := []struct {
		name string
		env  func(*testing.T, signoffFixture) attest.Envelope
		want error
	}{
		{"unknown key", func(t *testing.T, f signoffFixture) attest.Envelope {
			other, otherID := testSignerKey(9)
			s := f.prepare(t).Statement
			s.KeyID = otherID
			return mustSign(t, other, s)
		}, ErrSignoffRefused},
		{"revoked key", func(t *testing.T, f signoffFixture) attest.Envelope {
			env := mustSign(t, f.priv, f.prepare(t).Statement)
			if err := f.ops.RevokeKey(context.Background(), f.keyID, "lost", nil); err != nil {
				t.Fatal(err)
			}
			return env
		}, ErrSignoffRefused},
		{"disabled operator", func(t *testing.T, f signoffFixture) attest.Envelope {
			env := mustSign(t, f.priv, f.prepare(t).Statement)
			if err := f.ops.Disable(context.Background(), f.op.ID); err != nil {
				t.Fatal(err)
			}
			return env
		}, ErrSignoffRefused},
		{"forged signature", func(t *testing.T, f signoffFixture) attest.Envelope {
			forger, _ := testSignerKey(8)
			env := mustSign(t, forger, f.prepare(t).Statement)
			env.Signatures[0].KeyID = f.keyID
			return env
		}, ErrSignoffRefused},
		{"two signatures", func(t *testing.T, f signoffFixture) attest.Envelope {
			env := mustSign(t, f.priv, f.prepare(t).Statement)
			_, _, bob := f.enrol(t, "bob", 2)
			env, err := attest.AddSignature(env, bob)
			if err != nil {
				t.Fatal(err)
			}
			return env
		}, ErrSignoffRefused},
		{"signer is not the named key", func(t *testing.T, f signoffFixture) attest.Envelope {
			_, _, bob := f.enrol(t, "bob", 2)
			return mustSign(t, bob, f.prepare(t).Statement)
		}, ErrSignoffRefused},
		{"another operator's name", func(t *testing.T, f signoffFixture) attest.Envelope {
			f.enrol(t, "bob", 2)
			return edit(func(s *attest.Statement) { s.Operator = "bob" })(t, f)
		}, ErrSignoffRefused},
		{"not base64", func(t *testing.T, f signoffFixture) attest.Envelope {
			env := mustSign(t, f.priv, f.prepare(t).Statement)
			env.Payload = "%%%"
			return env
		}, ErrSignoffRefused},
		{"not canonical", func(t *testing.T, f signoffFixture) attest.Envelope {
			env := mustSign(t, f.priv, f.prepare(t).Statement)
			raw, _ := base64.StdEncoding.DecodeString(env.Payload)
			env.Payload = base64.StdEncoding.EncodeToString(append([]byte(" "), raw...))
			return env
		}, ErrSignoffRefused},
		{"wrong type", edit(func(s *attest.Statement) { s.Type = "other/v1" }), ErrSignoffRefused},
		{"wrong kind", edit(func(s *attest.Statement) { s.Kind = "authorization" }), ErrSignoffRefused},
		{"another engagement", edit(func(s *attest.Statement) { s.EngagementID++ }), ErrSignoffRefused},
		{"empty attestation", edit(func(s *attest.Statement) { s.Attestation = " " }), ErrSignoffRefused},
		{"subject with an unknown field", edit(func(s *attest.Statement) {
			s.Subject = json.RawMessage(strings.Replace(string(s.Subject), "{", `{"extra":1,`, 1))
		}), ErrSignoffRefused},
		{"issued_at not RFC 3339", edit(func(s *attest.Statement) { s.IssuedAt = "yesterday" }), ErrSignoffRefused},
		{"chain head does not match", edit(func(s *attest.Statement) { s.ChainHead = strings.Repeat("0", 64) }), ErrSignoffRefused},
		{"chain row not sealed", edit(func(s *attest.Statement) { s.ChainRowID += 1000 }), ErrSignoffRefused},
		{"head without a row", edit(func(s *attest.Statement) { s.ChainRowID = 0 }), ErrSignoffRefused},
		{"empty anchor on a sealed chain", edit(func(s *attest.Statement) { s.ChainRowID, s.ChainHead = 0, "" }), ErrSignoffRefused},
		{"content hash differs", subject(func(sub *RoESubject) { sub.ContentHash = strings.Repeat("f", 64) }), ErrSignoffStale},
		{"another RoE version", subject(func(sub *RoESubject) { sub.Version++ }), ErrSignoffStale},
		{"another RoE", subject(func(sub *RoESubject) { sub.RoEID++ }), ErrSignoffStale},
		{"issued too long ago", edit(func(s *attest.Statement) {
			s.IssuedAt = time.Now().Add(-signoffSkew - time.Minute).UTC().Format(time.RFC3339)
		}), ErrSignoffStale},
		{"issued in the future", edit(func(s *attest.Statement) {
			s.IssuedAt = time.Now().Add(signoffSkew + time.Minute).UTC().Format(time.RFC3339)
		}), ErrSignoffStale},
		{"draft edited after signing", func(t *testing.T, f signoffFixture) attest.Envelope {
			env := mustSign(t, f.priv, f.prepare(t).Statement)
			if _, err := f.roes.SaveDraft(context.Background(), f.eng.ID, json.RawMessage(signableRoE), "added a line", "agent"); err != nil {
				t.Fatal(err)
			}
			return env
		}, ErrSignoffStale},
		{"authorization attached after signing", func(t *testing.T, f signoffFixture) attest.Envelope {
			env := mustSign(t, f.priv, f.prepare(t).Statement)
			ctx := context.Background()
			a, _, err := f.auths.Create(ctx, CreateAuthorizationInput{Title: "t", ClientName: "c", Document: []byte("d"), AttestedBy: "op"})
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := f.engs.SetAuthorization(ctx, f.eng.ID, a.ID, nil); err != nil {
				t.Fatal(err)
			}
			return env
		}, ErrSignoffStale},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newSignoffFixture(t, "refuse")
			_, err := f.submit(tc.env(t, f))
			if !errors.Is(err, tc.want) {
				t.Fatalf("Sign = %v, want %v", err, tc.want)
			}
			f.assertNothingSigned(t)
		})
	}
}

func TestRoESignoffBindsTheAuthorization(t *testing.T) {
	t.Parallel()
	f := newSignoffFixture(t, "authz")
	ctx := context.Background()
	a, _, err := f.auths.Create(ctx, CreateAuthorizationInput{Title: "t", ClientName: "c", Document: []byte("contract"), AttestedBy: "op"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.engs.SetAuthorization(ctx, f.eng.ID, a.ID, nil); err != nil {
		t.Fatal(err)
	}
	p := f.prepare(t)
	var sub RoESubject
	if err := json.Unmarshal(p.Statement.Subject, &sub); err != nil || sub.AuthorizationSHA256 != a.DocumentSHA256 || !strings.Contains(p.Summary, a.DocumentSHA256) {
		t.Fatalf("subject = %+v (%v), summary %q; want authorization %s", sub, err, p.Summary, a.DocumentSHA256)
	}
	if _, err := f.submit(mustSign(t, f.priv, p.Statement)); err != nil {
		t.Fatalf("Sign: %v", err)
	}
}

func TestRoESignoffEmptyChain(t *testing.T) {
	t.Parallel()
	f := signoffFixture{roeFixture: newRoEFixture(t)}
	ctx := context.Background()
	f.ops = NewOperators(f.pool)
	f.eng = f.start(t, "empty-chain", EngagementPlanned)
	if _, err := f.roes.SaveDraft(ctx, f.eng.ID, json.RawMessage(signableRoE), "", "agent"); err != nil {
		t.Fatal(err)
	}
	f.op, f.keyID, f.priv = f.enrol(t, "alice", 1)
	p := f.prepare(t)
	if p.Statement.ChainRowID != 0 || p.Statement.ChainHead != "" {
		t.Fatalf("anchor on an empty chain = %d %q", p.Statement.ChainRowID, p.Statement.ChainHead)
	}
	if _, err := f.submit(mustSign(t, f.priv, p.Statement)); err != nil {
		t.Fatalf("Sign with an empty chain: %v", err)
	}
}

func TestRoEPrepareSignoffRefusals(t *testing.T) {
	t.Parallel()
	f := newSignoffFixture(t, "prepare")
	ctx := context.Background()
	in := func(mut func(*PrepareRoESignoffInput)) PrepareRoESignoffInput {
		v := PrepareRoESignoffInput{EngagementID: f.eng.ID, Operator: "alice", KeyID: f.keyID, Attestation: "ok"}
		mut(&v)
		return v
	}
	for name, tc := range map[string]struct {
		in   PrepareRoESignoffInput
		want error
	}{
		"no attestation":     {in(func(v *PrepareRoESignoffInput) { v.Attestation = " " }), nil},
		"unknown key":        {in(func(v *PrepareRoESignoffInput) { v.KeyID = "nope" }), ErrSignoffRefused},
		"another operator":   {in(func(v *PrepareRoESignoffInput) { v.Operator = "bob" }), ErrSignoffRefused},
		"unknown engagement": {in(func(v *PrepareRoESignoffInput) { v.EngagementID = 999999 }), ErrNotFound},
	} {
		_, err := f.roes.PrepareSignoff(ctx, tc.in)
		if err == nil || (tc.want != nil && !errors.Is(err, tc.want)) {
			t.Errorf("%s: PrepareSignoff = %v, want %v", name, err, tc.want)
		}
	}
	if _, err := f.roes.Sign(ctx, SignRoEInput{EngagementID: f.eng.ID, SignedBy: "op", Attestation: "ok"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.roes.PrepareSignoff(ctx, in(func(*PrepareRoESignoffInput) {})); !errors.Is(err, ErrNotFound) {
		t.Errorf("prepare with no draft = %v, want ErrNotFound", err)
	}
	var nilRoEs *RoEs
	if _, err := nilRoEs.PrepareSignoff(ctx, in(func(*PrepareRoESignoffInput) {})); err == nil {
		t.Error("nil store prepared a sign-off")
	}
}
