package httpapi

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"tester-harness/internal/attest"
)

func (a *API) operatorsList(w http.ResponseWriter, r *http.Request) {
	if a.d.Operators == nil {
		writeErr(w, http.StatusServiceUnavailable, "operators need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	ops, err := a.d.Operators.List(ctx)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": ops})
}

func (a *API) operatorsCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Handle      string `json:"handle"`
		DisplayName string `json:"display_name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if a.d.Operators == nil {
		writeErr(w, http.StatusServiceUnavailable, "operators need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	op, err := a.d.Operators.Create(ctx, req.Handle, req.DisplayName)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, op)
}

func (a *API) operatorEnrolKey(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid operator id")
		return
	}
	var req struct {
		Alg       string          `json:"alg"`
		PublicKey string          `json:"public_key"` // base64 (std)
		Label     string          `json:"label"`
		Proof     json.RawMessage `json:"proof"` // a DSSE envelope signed by this key
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if a.d.Operators == nil {
		writeErr(w, http.StatusServiceUnavailable, "operators need Postgres")
		return
	}
	pub, err := base64.StdEncoding.DecodeString(strings.TrimSpace(req.PublicKey))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		writeErr(w, http.StatusBadRequest, "public_key must be base64 of a 32-byte Ed25519 key")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	op, err := a.d.Operators.Get(ctx, id)
	if err != nil {
		writeLookupErr(w, err, "operator not found")
		return
	}
	if !op.Enabled() {
		writeErr(w, http.StatusConflict, "operator "+op.Handle+" is disabled")
		return
	}
	keyID := attest.KeyID(ed25519.PublicKey(pub))
	if err := verifyEnrolProof(req.Proof, ed25519.PublicKey(pub), keyID, op.Handle, time.Now()); err != nil {
		writeErr(w, http.StatusBadRequest, "proof of possession failed: "+err.Error())
		return
	}
	key, err := a.d.Operators.EnrolKey(ctx, id, req.Alg, pub, keyID, req.Label, req.Proof)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, key)
}

// operatorKeyPrepare returns the proof-of-possession statement a new key signs
// to be enrolled for the operator, so a browser or other client builds no
// statement itself.
func (a *API) operatorKeyPrepare(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid operator id")
		return
	}
	var req struct {
		PublicKey string `json:"public_key"` // base64 (std)
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if a.d.Operators == nil {
		writeErr(w, http.StatusServiceUnavailable, "operators need Postgres")
		return
	}
	pub, err := base64.StdEncoding.DecodeString(strings.TrimSpace(req.PublicKey))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		writeErr(w, http.StatusBadRequest, "public_key must be base64 of a 32-byte Ed25519 key")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	op, err := a.d.Operators.Get(ctx, id)
	if err != nil {
		writeLookupErr(w, err, "operator not found")
		return
	}
	if !op.Enabled() {
		writeErr(w, http.StatusConflict, "operator "+op.Handle+" is disabled")
		return
	}
	keyID := attest.KeyID(ed25519.PublicKey(pub))
	stmt, err := attest.EnrolStatement(op.Handle, keyID, time.Now())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	canon, err := stmt.Canonical()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	sum := sha256.Sum256(canon)
	writeJSON(w, http.StatusOK, map[string]any{
		"statement":        base64.StdEncoding.EncodeToString(canon),
		"statement_sha256": hex.EncodeToString(sum[:]),
		"payload_type":     attest.PayloadType,
		"key_id":           keyID,
		"summary":          fmt.Sprintf("Enrol key %s for operator %s", attest.ShortKeyID(keyID), op.Handle),
	})
}

// A proof of possession is accepted for this long after it was issued, and
// this far ahead of the server's clock.
const (
	enrolProofMaxAge = 24 * time.Hour
	enrolProofSkew   = 10 * time.Minute
)

// verifyEnrolProof checks that proof is a recent DSSE envelope over an `enrol`
// statement for keyID and the operator handle, signed by the key being
// enrolled: a key can only be enrolled by someone who holds its private half,
// and only for the operator its proof names.
func verifyEnrolProof(proof json.RawMessage, pub ed25519.PublicKey, keyID, handle string, now time.Time) error {
	if len(proof) == 0 {
		return errors.New("a proof of possession is required")
	}
	var env attest.Envelope
	if err := json.Unmarshal(proof, &env); err != nil {
		return fmt.Errorf("invalid proof envelope: %w", err)
	}
	verified, err := attest.Verify(env, func(kid string) (ed25519.PublicKey, bool) {
		if kid == keyID {
			return pub, true
		}
		return nil, false
	})
	if err != nil {
		return err
	}
	stmt := verified[0].Statement
	switch {
	case stmt.Type != attest.StatementType:
		return fmt.Errorf("proof statement type is %q, want %q", stmt.Type, attest.StatementType)
	case stmt.Kind != attest.KindEnrol:
		return fmt.Errorf("proof statement kind is %q, want %s", stmt.Kind, attest.KindEnrol)
	case stmt.Operator != handle:
		return fmt.Errorf("proof is for operator %q, not %q", stmt.Operator, handle)
	}
	var subj struct {
		KeyID    string `json:"key_id"`
		Operator string `json:"operator"`
	}
	if err := json.Unmarshal(stmt.Subject, &subj); err != nil {
		return fmt.Errorf("proof subject: %w", err)
	}
	if subj.KeyID != keyID {
		return errors.New("proof subject key_id does not match the enrolled key")
	}
	if subj.Operator != handle {
		return fmt.Errorf("proof subject names operator %q, not %q", subj.Operator, handle)
	}
	issued, err := time.Parse(time.RFC3339, stmt.IssuedAt)
	if err != nil {
		return fmt.Errorf("proof issued_at %q is not RFC 3339", stmt.IssuedAt)
	}
	if age := now.Sub(issued); age > enrolProofMaxAge || age < -enrolProofSkew {
		return fmt.Errorf("proof was issued at %s; it must be from the last %s (make a new one)", stmt.IssuedAt, enrolProofMaxAge)
	}
	return nil
}

func (a *API) operatorRevokeKey(w http.ResponseWriter, r *http.Request) {
	keyID := strings.TrimSpace(r.PathValue("key_id"))
	var req struct {
		Reason           string `json:"reason"`
		CompromisedSince string `json:"compromised_since"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if a.d.Operators == nil {
		writeErr(w, http.StatusServiceUnavailable, "operators need Postgres")
		return
	}
	var since *time.Time
	if s := strings.TrimSpace(req.CompromisedSince); s != "" {
		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "compromised_since must be an RFC3339 timestamp")
			return
		}
		since = &t
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	if err := a.d.Operators.RevokeKey(ctx, keyID, req.Reason, since); err != nil {
		writeLookupErr(w, err, "active key not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"key_id": keyID, "revoked": true})
}

func (a *API) operatorDisable(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid operator id")
		return
	}
	if a.d.Operators == nil {
		writeErr(w, http.StatusServiceUnavailable, "operators need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	if _, err := a.d.Operators.Get(ctx, id); err != nil {
		writeLookupErr(w, err, "operator not found")
		return
	}
	if err := a.d.Operators.Disable(ctx, id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "disabled": true})
}

// signoffVerify re-checks a stored sign-off and names every check it fails.
func (a *API) signoffVerify(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid signoff id")
		return
	}
	if a.d.Signoffs == nil {
		writeErr(w, http.StatusServiceUnavailable, "signoffs need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	v, err := a.d.Signoffs.Verify(ctx, id)
	if err != nil {
		writeLookupErr(w, err, "signoff not found")
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (a *API) signoffGet(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid signoff id")
		return
	}
	if a.d.Signoffs == nil {
		writeErr(w, http.StatusServiceUnavailable, "signoffs need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	sf, err := a.d.Signoffs.Get(ctx, id)
	if err != nil {
		writeLookupErr(w, err, "signoff not found")
		return
	}
	writeJSON(w, http.StatusOK, sf)
}
