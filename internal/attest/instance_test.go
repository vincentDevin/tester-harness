package attest

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

var checkpointSubject = map[string]any{"row_id": 42, "head_hash": "ab12", "sealed_rows": 42}

func TestInstanceStatementRoundTrip(t *testing.T) {
	priv := fixedKey(t, 7)
	pub := priv.Public().(ed25519.PublicKey)
	issued := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

	env, err := SignInstance(priv, KindChainCheckpoint, checkpointSubject, issued)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := SignInstance(priv, KindChainCheckpoint, checkpointSubject, issued)
	if env.Payload != again.Payload || env.Signatures[0] != again.Signatures[0] {
		t.Error("signing the same statement twice gave different envelopes")
	}
	stmt, err := VerifyInstance(env, pub, KindChainCheckpoint)
	if err != nil {
		t.Fatal(err)
	}
	if stmt.KeyID != KeyID(pub) || stmt.IssuedAt != "2026-01-02T03:04:05Z" || string(stmt.Subject) != `{"head_hash":"ab12","row_id":42,"sealed_rows":42}` {
		t.Errorf("statement = %+v", stmt)
	}
}

// An instance statement and an operator sign-off, even signed by the same key,
// never verify as each other; nor does one instance kind as another.
func TestInstanceAndSignoffCannotStandInForEachOther(t *testing.T) {
	priv := fixedKey(t, 7)
	pub := priv.Public().(ed25519.PublicKey)
	inst, err := SignInstance(priv, KindChainCheckpoint, checkpointSubject, time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	signoff, err := Sign(priv, sampleStatement())
	if err != nil {
		t.Fatal(err)
	}

	if _, err := Verify(inst, resolverFor(pub)); err == nil {
		t.Error("an instance statement verified as a sign-off")
	}
	relabelled := inst
	relabelled.PayloadType = PayloadType
	if _, err := Verify(relabelled, resolverFor(pub)); err == nil {
		t.Error("an instance statement relabelled as a sign-off verified")
	}
	if _, err := VerifyInstance(signoff, pub, KindChainCheckpoint); err == nil {
		t.Error("a sign-off verified as an instance statement")
	}
	relabelled = signoff
	relabelled.PayloadType = InstancePayloadType
	if _, err := VerifyInstance(relabelled, pub, KindChainCheckpoint); err == nil {
		t.Error("a sign-off relabelled as an instance statement verified")
	}
	if _, err := VerifyInstance(inst, pub, KindBundleManifest); err == nil || !strings.Contains(err.Error(), "not a bundle_manifest") {
		t.Errorf("a checkpoint verified as a manifest: %v", err)
	}
}

func TestVerifyInstanceRefusals(t *testing.T) {
	priv, other := fixedKey(t, 7), fixedKey(t, 8)
	pub := priv.Public().(ed25519.PublicKey)
	env, err := SignInstance(priv, KindBundleManifest, map[string]string{"sha256": "00"}, time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	// resign signs payload, a statement built by hand, with priv.
	resign := func(stmt InstanceStatement) Envelope {
		payload, err := stmt.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		return Envelope{PayloadType: InstancePayloadType, Payload: base64.StdEncoding.EncodeToString(payload),
			Signatures: []Signature{signature(priv, InstancePayloadType, payload)}}
	}
	base := InstanceStatement{Type: InstanceStatementType, Kind: KindBundleManifest, KeyID: KeyID(pub), Subject: json.RawMessage(`{}`), IssuedAt: "x"}
	wrongType, otherKey := base, base
	wrongType.Type = StatementType
	otherKey.KeyID = KeyID(other.Public().(ed25519.PublicKey))
	tampered := env
	tampered.Payload = base64.StdEncoding.EncodeToString(bytes.Replace(mustDecode(t, env.Payload), []byte(`"00"`), []byte(`"01"`), 1))

	for name, c := range map[string]struct {
		env  Envelope
		pub  ed25519.PublicKey
		want string
	}{
		"another key's public key": {env, other.Public().(ed25519.PublicKey), "no valid signature"},
		"a tampered subject":       {tampered, pub, "no valid signature"},
		"bad base64":               {Envelope{PayloadType: InstancePayloadType, Payload: "%"}, pub, "decode payload"},
		"not canonical":            {Envelope{PayloadType: InstancePayloadType, Payload: base64.StdEncoding.EncodeToString([]byte(`{ }`))}, pub, "not in canonical form"},
		"not a statement":          {Envelope{PayloadType: InstancePayloadType, Payload: base64.StdEncoding.EncodeToString([]byte(`[`))}, pub, "decode statement"},
		"a sign-off type tag":      {resign(wrongType), pub, "unexpected statement type"},
		"another key named":        {resign(otherKey), pub, "names a key other than its signer"},
	} {
		if _, err := VerifyInstance(c.env, c.pub, KindBundleManifest); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", name, err, c.want)
		}
	}

	if _, err := SignInstance(priv, KindEnrol, nil, time.Unix(0, 0)); err == nil {
		t.Error("signed an instance statement of an operator kind")
	}
	if _, err := SignInstance(priv, KindChainCheckpoint, func() {}, time.Unix(0, 0)); err == nil {
		t.Error("signed a subject that is not JSON")
	}
}

func mustDecode(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func FuzzParseInstanceStatement(f *testing.F) {
	env, _ := SignInstance(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize)), KindChainCheckpoint, checkpointSubject, time.Unix(0, 0))
	if raw, err := base64.StdEncoding.DecodeString(env.Payload); err == nil {
		f.Add(raw)
	}
	f.Add([]byte("{}"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		s, err := ParseInstanceStatement(raw)
		if err != nil {
			return
		}
		if again, err := s.Canonical(); err != nil || !bytes.Equal(again, raw) {
			t.Fatalf("ParseInstanceStatement accepted a non-canonical input:\n in: %s\nout: %s", raw, again)
		}
	})
}
