package attest

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"go/build"
	"strings"
	"testing"
	"time"
)

func fixedKey(t *testing.T, seed byte) ed25519.PrivateKey {
	t.Helper()
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
}

func sampleStatement() Statement {
	return Statement{
		Type:         StatementType,
		Kind:         "roe_signoff",
		Operator:     "alice",
		KeyID:        "k1",
		EngagementID: 7,
		Subject:      []byte(`{"roe_version":2}`),
		Attestation:  "approved per <RoE> & scope",
		ChainHead:    "abc",
		ChainRowID:   42,
		IssuedAt:     "2026-03-15T12:00:00Z",
	}
}

func TestPAEMatchesDSSESpec(t *testing.T) {
	t.Parallel()
	got := PAE("http://example.com/HelloWorld", []byte("hello world"))
	want := "DSSEv1 29 http://example.com/HelloWorld 11 hello world"
	if string(got) != want {
		t.Errorf("PAE = %q, want %q", got, want)
	}
}

func TestStatementCanonicalGolden(t *testing.T) {
	t.Parallel()
	got, err := sampleStatement().Canonical()
	if err != nil {
		t.Fatalf("Canonical: %v", err)
	}
	want := `{"attestation":"approved per <RoE> & scope","chain_head":"abc","chain_row_id":42,"engagement_id":7,"issued_at":"2026-03-15T12:00:00Z","key_id":"k1","kind":"roe_signoff","operator":"alice","subject":{"roe_version":2},"type":"tester-harness/signoff/v1"}`
	if string(got) != want {
		t.Errorf("Canonical =\n%s\nwant\n%s", got, want)
	}
	// The canonical form parses and re-serialises to itself.
	parsed, err := ParseStatement(got)
	if err != nil {
		t.Fatalf("ParseStatement(canonical): %v", err)
	}
	if again, _ := parsed.Canonical(); !bytes.Equal(again, got) {
		t.Error("canonical statement did not round-trip through ParseStatement")
	}
}

func TestSignRefusesASubjectThatIsNotJSON(t *testing.T) {
	t.Parallel()
	s := sampleStatement()
	s.Subject = []byte(`{"roe_version":`)
	if env, err := Sign(fixedKey(t, 1), s); err == nil {
		t.Errorf("Sign = %+v, want an error for a subject that is not JSON", env)
	}
}

func TestSignVerifyRoundTripAndDeterminism(t *testing.T) {
	t.Parallel()
	priv := fixedKey(t, 1)
	pub := priv.Public().(ed25519.PublicKey)
	s := sampleStatement()

	env, err := Sign(priv, s)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if env.PayloadType != PayloadType {
		t.Errorf("payloadType = %q", env.PayloadType)
	}
	if len(env.Signatures) != 1 || env.Signatures[0].KeyID != KeyID(pub) {
		t.Fatalf("signatures = %+v", env.Signatures)
	}

	// Ed25519 signing is deterministic: a second signing is byte-identical.
	env2, _ := Sign(priv, s)
	if env.Payload != env2.Payload || env.Signatures[0].Sig != env2.Signatures[0].Sig {
		t.Error("signing the same statement twice differed")
	}

	vs, err := Verify(env, resolverFor(pub))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if len(vs) != 1 || vs[0].Statement.Operator != "alice" || vs[0].KeyID != KeyID(pub) {
		t.Errorf("verified = %+v", vs)
	}
}

func TestVerifyRejectsTampering(t *testing.T) {
	t.Parallel()
	priv := fixedKey(t, 2)
	pub := priv.Public().(ed25519.PublicKey)
	good := resolverFor(pub)
	env, _ := Sign(priv, sampleStatement())

	// A changed payload (still canonical) no longer matches the signature.
	raw, _ := base64.StdEncoding.DecodeString(env.Payload)
	tampered := env
	tampered.Payload = base64.StdEncoding.EncodeToString(bytes.Replace(raw, []byte("alice"), []byte("molly"), 1))
	if _, err := Verify(tampered, good); err == nil {
		t.Error("a tampered payload verified")
	}

	// Wrong payloadType.
	wrongType := env
	wrongType.PayloadType = "application/json"
	if _, err := Verify(wrongType, good); err == nil {
		t.Error("a wrong payloadType verified")
	}

	// No key enrolled for the signer.
	if _, err := Verify(env, func(string) (ed25519.PublicKey, bool) { return nil, false }); err == nil {
		t.Error("an unresolved key verified")
	}

	// A different key than the signer.
	other := fixedKey(t, 3).Public().(ed25519.PublicKey)
	if _, err := Verify(env, func(string) (ed25519.PublicKey, bool) { return other, true }); err == nil {
		t.Error("the wrong key verified")
	}
}

func TestParseStatementIsStrict(t *testing.T) {
	t.Parallel()
	canon, _ := sampleStatement().Canonical()

	// An unknown field is refused.
	withExtra := bytes.Replace(canon, []byte(`"type":`), []byte(`"extra":1,"type":`), 1)
	if _, err := ParseStatement(withExtra); err == nil {
		t.Error("an unknown field was accepted")
	}
	// A non-canonical encoding (leading space) is refused.
	if _, err := ParseStatement(append([]byte(" "), canon...)); err == nil {
		t.Error("a non-canonical statement was accepted")
	}
	// Trailing data is refused.
	if _, err := ParseStatement(append(append([]byte{}, canon...), '{', '}')); err == nil {
		t.Error("trailing data was accepted")
	}
	// Input that is not JSON at all is refused at decode.
	if _, err := ParseStatement([]byte("not json")); err == nil {
		t.Error("non-JSON input was accepted")
	}
}

func TestAddSignatureRejectsBadEnvelope(t *testing.T) {
	t.Parallel()
	priv := fixedKey(t, 6)
	env, _ := Sign(priv, sampleStatement())

	wrongType := env
	wrongType.PayloadType = "application/json"
	if _, err := AddSignature(wrongType, priv); err == nil {
		t.Error("AddSignature accepted a foreign payloadType")
	}

	badPayload := env
	badPayload.Payload = "!!! not base64 !!!"
	if _, err := AddSignature(badPayload, priv); err == nil {
		t.Error("AddSignature accepted a non-base64 payload")
	}
}

func TestVerifySkipsUnreadableSignature(t *testing.T) {
	t.Parallel()
	priv := fixedKey(t, 7)
	pub := priv.Public().(ed25519.PublicKey)
	env, _ := Sign(priv, sampleStatement())

	// A signature whose Sig is not valid base64 is skipped; the real one still
	// verifies, so one valid signature remains.
	env.Signatures = append([]Signature{{KeyID: KeyID(pub), Sig: "@@ not base64 @@"}}, env.Signatures...)
	vs, err := Verify(env, resolverFor(pub))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if len(vs) != 1 {
		t.Errorf("verified = %d, want 1 (the unreadable signature skipped)", len(vs))
	}
}

func TestAddSignatureCarriesTwoSigners(t *testing.T) {
	t.Parallel()
	a, b := fixedKey(t, 4), fixedKey(t, 5)
	apub := a.Public().(ed25519.PublicKey)
	bpub := b.Public().(ed25519.PublicKey)

	env, err := Sign(a, sampleStatement())
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	env, err = AddSignature(env, b)
	if err != nil {
		t.Fatalf("AddSignature: %v", err)
	}
	if len(env.Signatures) != 2 {
		t.Fatalf("signatures = %d, want 2", len(env.Signatures))
	}

	resolver := func(id string) (ed25519.PublicKey, bool) {
		switch id {
		case KeyID(apub):
			return apub, true
		case KeyID(bpub):
			return bpub, true
		}
		return nil, false
	}
	vs, err := Verify(env, resolver)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if len(vs) != 2 {
		t.Errorf("verified = %d, want 2", len(vs))
	}
}

func TestPackageImportsOnlyStdlib(t *testing.T) {
	t.Parallel()
	pkg, err := build.ImportDir(".", 0)
	if err != nil {
		t.Fatalf("ImportDir: %v", err)
	}
	for _, path := range pkg.Imports {
		if strings.Contains(path, ".") || strings.HasPrefix(path, "tester-harness/") {
			t.Errorf("non-stdlib import %q: the standalone verifier must stay dependency-light", path)
		}
	}
}

func resolverFor(pub ed25519.PublicKey) KeyResolver {
	id := KeyID(pub)
	return func(keyID string) (ed25519.PublicKey, bool) {
		if keyID == id {
			return pub, true
		}
		return nil, false
	}
}

func TestShortKeyID(t *testing.T) {
	long := strings.Repeat("ab", 32)
	if got := ShortKeyID(long); got != "abababababab…" {
		t.Errorf("ShortKeyID(64 hex) = %q", got)
	}
	if got := ShortKeyID("abc"); got != "abc" {
		t.Errorf("ShortKeyID(short) = %q", got)
	}
}

func TestEnrolStatementIsCanonicalAndNamesTheKey(t *testing.T) {
	issued := time.Date(2026, 1, 2, 3, 4, 5, 0, time.FixedZone("x", 3600))
	s, err := EnrolStatement("alice", "ab12", issued)
	if err != nil {
		t.Fatal(err)
	}
	canon, err := s.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseStatement(canon)
	if err != nil {
		t.Fatalf("enrol statement does not parse: %v", err)
	}
	if got.Kind != KindEnrol || got.Operator != "alice" || got.KeyID != "ab12" || got.IssuedAt != "2026-01-02T02:04:05Z" {
		t.Errorf("statement = %+v", got)
	}
	if string(got.Subject) != `{"key_id":"ab12","operator":"alice"}` {
		t.Errorf("subject = %s", got.Subject)
	}
}
