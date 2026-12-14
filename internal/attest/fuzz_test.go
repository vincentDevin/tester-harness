package attest

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"testing"
)

func FuzzParseStatement(f *testing.F) {
	canon, _ := sampleStatement().Canonical()
	f.Add(canon)
	f.Add([]byte("{}"))
	f.Add([]byte(`{"type":"tester-harness/signoff/v1"}`))
	f.Add([]byte(` {"type":"x"}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		s, err := ParseStatement(raw)
		if err != nil {
			return
		}
		// Anything accepted must have been canonical: re-serialising is identical.
		again, err := s.Canonical()
		if err != nil {
			t.Fatalf("Canonical of a parsed statement failed: %v", err)
		}
		if !bytes.Equal(again, raw) {
			t.Fatalf("ParseStatement accepted a non-canonical input:\n in: %s\nout: %s", raw, again)
		}
	})
}

func FuzzVerify(f *testing.F) {
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	pub := priv.Public().(ed25519.PublicKey)
	env, _ := Sign(priv, sampleStatement())
	if raw, err := json.Marshal(env); err == nil {
		f.Add(raw)
	}
	f.Add([]byte("{}"))
	f.Add([]byte(`{"payloadType":"application/vnd.tester-harness.signoff+json","payload":"","signatures":[]}`))
	f.Fuzz(func(_ *testing.T, raw []byte) {
		var env Envelope
		if json.Unmarshal(raw, &env) != nil {
			return
		}
		// Must never panic; a bad envelope is an error, not a crash.
		_, _ = Verify(env, func(string) (ed25519.PublicKey, bool) { return pub, true })
	})
}
