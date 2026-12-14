package httpapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"tester-harness/internal/attest"
)

func postJSON(t *testing.T, h http.Handler, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal body: %v", err)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw)))
	return rec
}

// enrolProof builds a DSSE envelope over a fresh `enrol` statement for keyID
// and handle, signed by priv: the proof of possession the enrol endpoint
// requires. mut alters the statement before it is signed.
func enrolProof(t *testing.T, priv ed25519.PrivateKey, keyID, handle string, mut ...func(*attest.Statement)) json.RawMessage {
	t.Helper()
	subject, _ := json.Marshal(map[string]any{"operator": handle, "key_id": keyID})
	stmt := attest.Statement{
		Type: attest.StatementType, Kind: "enrol", Operator: handle, KeyID: keyID,
		Subject: subject, IssuedAt: time.Now().UTC().Format(time.RFC3339),
	}
	for _, m := range mut {
		m(&stmt)
	}
	env, err := attest.Sign(priv, stmt)
	if err != nil {
		t.Fatalf("sign enrol proof: %v", err)
	}
	raw, _ := json.Marshal(env)
	return raw
}

func TestOperatorEnrolmentNeedsProofOfPossession(t *testing.T) {
	t.Parallel()
	f := newPGFixture(t)
	h := New(f.deps).Handler()

	rec := postJSON(t, h, "/api/operators", map[string]any{"handle": "alice", "display_name": "Alice"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create operator = %d: %s", rec.Code, rec.Body.String())
	}
	var op map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &op); err != nil {
		t.Fatalf("decode operator: %v", err)
	}
	ids := strconv.FormatInt(int64(op["id"].(float64)), 10)

	pub, priv, _ := ed25519.GenerateKey(nil)
	keyID := attest.KeyID(pub)
	pubB64 := base64.StdEncoding.EncodeToString(pub)

	// A valid proof of possession enrols the key.
	rec = postJSON(t, h, "/api/operators/"+ids+"/keys", map[string]any{
		"alg": "ed25519", "public_key": pubB64, "label": "laptop",
		"proof": enrolProof(t, priv, keyID, "alice"),
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("enrol with a valid proof = %d: %s", rec.Code, rec.Body.String())
	}
	// The proof is kept, and checks offline: the key names itself and alice.
	var kept []byte
	if err := f.pool.QueryRow(context.Background(), `SELECT enrol_envelope::text FROM harness.operator_keys WHERE key_id = $1`, keyID).Scan(&kept); err != nil {
		t.Fatal(err)
	}
	var env attest.Envelope
	if err := json.Unmarshal(kept, &env); err != nil {
		t.Fatal(err)
	}
	if v, err := attest.Verify(env, func(id string) (ed25519.PublicKey, bool) { return pub, id == keyID }); err != nil ||
		v[0].Statement.Kind != attest.KindEnrol || v[0].Statement.Operator != "alice" || v[0].Statement.KeyID != keyID {
		t.Errorf("kept proof = %+v, %v", v, err)
	}

	// No proof is refused.
	rec = postJSON(t, h, "/api/operators/"+ids+"/keys", map[string]any{"alg": "ed25519", "public_key": pubB64})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("enrol without a proof = %d, want 400", rec.Code)
	}

	// A proof signed by a different key than the one being enrolled is refused.
	otherPub, _, _ := ed25519.GenerateKey(nil)
	rec = postJSON(t, h, "/api/operators/"+ids+"/keys", map[string]any{
		"alg": "ed25519", "public_key": base64.StdEncoding.EncodeToString(otherPub),
		"proof": enrolProof(t, priv, keyID, "alice"), // proof is for the first key, not otherPub
	})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("enrol with a mismatched proof = %d, want 400", rec.Code)
	}

	// A key that is not 32 bytes of base64 is refused before anything is looked up.
	rec = postJSON(t, h, "/api/operators/"+ids+"/keys", map[string]any{"alg": "ed25519", "public_key": "c2hvcnQ="})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("enrol a short key = %d, want 400", rec.Code)
	}
	// The same key cannot be enrolled twice.
	rec = postJSON(t, h, "/api/operators/"+ids+"/keys", map[string]any{
		"alg": "ed25519", "public_key": pubB64, "proof": enrolProof(t, priv, keyID, "alice"),
	})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("enrol the same key again = %d, want 400", rec.Code)
	}
	// A handle is taken once.
	if rec := postJSON(t, h, "/api/operators", map[string]any{"handle": "alice"}); rec.Code != http.StatusBadRequest {
		t.Errorf("create a taken handle = %d, want 400", rec.Code)
	}

	// Revoke the enrolled key, then disable the operator.
	revoke := "/api/operators/" + ids + "/keys/" + keyID + "/revoke"
	if rec := postJSON(t, h, revoke, map[string]any{"compromised_since": "yesterday"}); rec.Code != http.StatusBadRequest {
		t.Errorf("revoke with a compromised_since that is not RFC 3339 = %d, want 400", rec.Code)
	}
	since := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	if rec := postJSON(t, h, revoke, map[string]any{"reason": "rotated", "compromised_since": since}); rec.Code != http.StatusOK {
		t.Fatalf("revoke = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := postJSON(t, h, revoke, map[string]any{"reason": "again"}); rec.Code != http.StatusNotFound {
		t.Errorf("revoke a revoked key = %d, want 404", rec.Code)
	}
	if rec := postJSON(t, h, "/api/operators/"+ids+"/disable", map[string]any{}); rec.Code != http.StatusOK {
		t.Fatalf("disable = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := postJSON(t, h, "/api/operators/999999/disable", map[string]any{}); rec.Code != http.StatusNotFound {
		t.Errorf("disable an unknown operator = %d, want 404", rec.Code)
	}

	// The operator still lists, now disabled with its key revoked.
	list := mustOK[map[string]any](t, h, "/api/operators")
	items, _ := list["items"].([]any)
	if len(items) == 0 {
		t.Fatal("no operators listed")
	}

	// An unknown signoff is a 404.
	if rec := get(h, "/api/signoffs/999999"); rec.Code != http.StatusNotFound {
		t.Errorf("unknown signoff = %d, want 404", rec.Code)
	}
}

// TestOperatorEnrolmentProofIsBound checks a proof enrols its key only for the
// operator it names, only while fresh, and only for an enabled operator.
func TestOperatorEnrolmentProofIsBound(t *testing.T) {
	t.Parallel()
	f := newPGFixture(t)
	h := New(f.deps).Handler()
	ctx := context.Background()
	alice, err := f.deps.Operators.Create(ctx, "alice", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.deps.Operators.Create(ctx, "bob", ""); err != nil {
		t.Fatal(err)
	}
	path := "/api/operators/" + strconv.FormatInt(alice.ID, 10) + "/keys"
	pub, priv, _ := ed25519.GenerateKey(nil)
	keyID := attest.KeyID(pub)
	enrol := func(proof json.RawMessage) int {
		return postJSON(t, h, path, map[string]any{
			"alg": "ed25519", "public_key": base64.StdEncoding.EncodeToString(pub), "proof": proof,
		}).Code
	}

	for name, proof := range map[string]json.RawMessage{
		"a proof for another operator": enrolProof(t, priv, keyID, "bob"),
		"a subject naming another operator": enrolProof(t, priv, keyID, "alice", func(s *attest.Statement) {
			s.Subject, _ = json.Marshal(map[string]any{"operator": "bob", "key_id": keyID})
		}),
		"a stale proof": enrolProof(t, priv, keyID, "alice", func(s *attest.Statement) {
			s.IssuedAt = time.Now().Add(-25 * time.Hour).UTC().Format(time.RFC3339)
		}),
	} {
		if code := enrol(proof); code != http.StatusBadRequest {
			t.Errorf("%s: enrol = %d, want 400", name, code)
		}
	}
	if got, err := f.deps.Operators.Get(ctx, alice.ID); err != nil || len(got.Keys) != 0 {
		t.Fatalf("a refused proof enrolled a key: %+v, %v", got.Keys, err)
	}
	if code := enrol(enrolProof(t, priv, keyID, "alice")); code != http.StatusCreated {
		t.Fatalf("a fresh proof for alice = %d, want 201", code)
	}

	if rec := postJSON(t, h, "/api/operators/999999/keys", map[string]any{
		"alg": "ed25519", "public_key": base64.StdEncoding.EncodeToString(pub), "proof": enrolProof(t, priv, keyID, "alice"),
	}); rec.Code != http.StatusNotFound {
		t.Errorf("enrol onto an unknown operator = %d, want 404", rec.Code)
	}
	if err := f.deps.Operators.Disable(ctx, alice.ID); err != nil {
		t.Fatal(err)
	}
	otherPub, otherPriv, _ := ed25519.GenerateKey(nil)
	rec := postJSON(t, h, path, map[string]any{
		"alg": "ed25519", "public_key": base64.StdEncoding.EncodeToString(otherPub),
		"proof": enrolProof(t, otherPriv, attest.KeyID(otherPub), "alice"),
	})
	if rec.Code != http.StatusConflict {
		t.Errorf("enrol onto a disabled operator = %d, want 409", rec.Code)
	}
}
