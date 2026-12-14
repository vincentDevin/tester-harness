// Package signofftest enrols test operators with deterministic Ed25519 keys
// and signs prepared sign-off statements with them, as an operator's own
// signer would.
package signofftest

import (
	"context"
	"crypto/ed25519"
	"testing"

	"tester-harness/internal/attest"
	pgdb "tester-harness/internal/database/postgres"
)

// Key returns the deterministic Ed25519 key for seed and its key id.
func Key(seed byte) (ed25519.PrivateKey, string) {
	s := make([]byte, ed25519.SeedSize)
	for i := range s {
		s[i] = seed
	}
	priv := ed25519.NewKeyFromSeed(s)
	return priv, attest.KeyID(priv.Public().(ed25519.PublicKey))
}

// Operator registers handle and enrols the key for seed. It returns the
// operator, the key id and the private key.
func Operator(t testing.TB, ops *pgdb.Operators, handle string, seed byte) (pgdb.Operator, string, ed25519.PrivateKey) {
	t.Helper()
	ctx := context.Background()
	op, err := ops.Create(ctx, handle, "")
	if err != nil {
		t.Fatalf("create operator %s: %v", handle, err)
	}
	priv, keyID := Key(seed)
	if _, err := ops.EnrolKey(ctx, op.ID, "ed25519", priv.Public().(ed25519.PublicKey), keyID, "test", nil); err != nil {
		t.Fatalf("enrol key for %s: %v", handle, err)
	}
	return op, keyID, priv
}

// Sign signs canonical statement bytes, as returned by prepare, with priv.
func Sign(t testing.TB, priv ed25519.PrivateKey, canonical []byte) attest.Envelope {
	t.Helper()
	stmt, err := attest.ParseStatement(canonical)
	if err != nil {
		t.Fatalf("parse prepared statement: %v", err)
	}
	return SignStatement(t, priv, stmt)
}

// SignStatement signs stmt with priv, for crafting statements a server must refuse.
func SignStatement(t testing.TB, priv ed25519.PrivateKey, stmt attest.Statement) attest.Envelope {
	t.Helper()
	env, err := attest.Sign(priv, stmt)
	if err != nil {
		t.Fatalf("sign statement: %v", err)
	}
	return env
}
