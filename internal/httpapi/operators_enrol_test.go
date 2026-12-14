package httpapi

import (
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"tester-harness/internal/attest"
)

func TestVerifyEnrolProof(t *testing.T) {
	now := time.Date(2026, 3, 15, 12, 0, 0, 0, time.UTC)
	pub, priv, _ := ed25519.GenerateKey(nil)
	keyID := attest.KeyID(pub)
	_, otherPriv, _ := ed25519.GenerateKey(nil)

	proof := func(signer ed25519.PrivateKey, mut func(*attest.Statement)) json.RawMessage {
		subject, _ := json.Marshal(map[string]string{"operator": "alice", "key_id": keyID})
		s := attest.Statement{
			Type: attest.StatementType, Kind: "enrol", Operator: "alice", KeyID: keyID,
			Subject: subject, IssuedAt: now.Format(time.RFC3339),
		}
		if mut != nil {
			mut(&s)
		}
		env, err := attest.Sign(signer, s)
		if err != nil {
			t.Fatal(err)
		}
		env.Signatures[0].KeyID = keyID
		raw, _ := json.Marshal(env)
		return raw
	}
	at := func(d time.Duration) func(*attest.Statement) {
		return func(s *attest.Statement) { s.IssuedAt = now.Add(d).Format(time.RFC3339) }
	}
	subject := func(v any) func(*attest.Statement) {
		return func(s *attest.Statement) { s.Subject, _ = json.Marshal(v) }
	}

	for name, tc := range map[string]struct {
		proof json.RawMessage
		want  string // "" = accepted
	}{
		"fresh":                  {proof(priv, nil), ""},
		"a day old, just":        {proof(priv, at(-enrolProofMaxAge)), ""},
		"slightly ahead":         {proof(priv, at(enrolProofSkew)), ""},
		"none":                   {nil, "required"},
		"not an envelope":        {json.RawMessage(`[1]`), "invalid proof envelope"},
		"signed by another key":  {proof(otherPriv, nil), "no valid signature"},
		"another statement type": {proof(priv, func(s *attest.Statement) { s.Type = "other/v1" }), "statement type"},
		"another kind":           {proof(priv, func(s *attest.Statement) { s.Kind = "roe" }), "kind"},
		"another operator":       {proof(priv, func(s *attest.Statement) { s.Operator = "bob" }), `for operator "bob"`},
		"subject not an object":  {proof(priv, subject([]int{1})), "proof subject"},
		"subject another key":    {proof(priv, subject(map[string]string{"operator": "alice", "key_id": "other"})), "key_id does not match"},
		"subject another operator": {
			proof(priv, subject(map[string]string{"operator": "bob", "key_id": keyID})), `names operator "bob"`,
		},
		"subject without operator": {proof(priv, subject(map[string]string{"key_id": keyID})), `names operator ""`},
		"issued_at not RFC 3339":   {proof(priv, func(s *attest.Statement) { s.IssuedAt = "yesterday" }), "not RFC 3339"},
		"too old":                  {proof(priv, at(-enrolProofMaxAge-time.Minute)), "must be from the last"},
		"from the future":          {proof(priv, at(enrolProofSkew+time.Minute)), "must be from the last"},
	} {
		err := verifyEnrolProof(tc.proof, pub, keyID, "alice", now)
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s: refused: %v", name, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%s: err = %v, want it to mention %q", name, err, tc.want)
		}
	}
}
