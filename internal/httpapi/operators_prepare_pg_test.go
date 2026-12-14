package httpapi

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strconv"
	"testing"

	"tester-harness/internal/attest"
)

// TestOperatorKeyPrepareEnrolsWhatItPrepares signs the prepared statement the
// way a browser does, over the DSSE PAE of the returned bytes, and enrols the
// key with that envelope as its proof.
func TestOperatorKeyPrepareEnrolsWhatItPrepares(t *testing.T) {
	t.Parallel()
	f := newPGFixture(t)
	h := New(f.deps).Handler()

	rec := postJSON(t, h, "/api/operators", map[string]any{"handle": "alice"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create operator = %d: %s", rec.Code, rec.Body.String())
	}
	var op struct{ ID int64 }
	if err := json.Unmarshal(rec.Body.Bytes(), &op); err != nil {
		t.Fatal(err)
	}
	base := "/api/operators/" + strconv.FormatInt(op.ID, 10) + "/keys"

	pub, priv, _ := ed25519.GenerateKey(nil)
	pubB64 := base64.StdEncoding.EncodeToString(pub)
	rec = postJSON(t, h, base+"/prepare", map[string]any{"public_key": pubB64})
	if rec.Code != http.StatusOK {
		t.Fatalf("prepare = %d: %s", rec.Code, rec.Body.String())
	}
	var prep struct {
		Statement       string `json:"statement"`
		StatementSHA256 string `json:"statement_sha256"`
		PayloadType     string `json:"payload_type"`
		KeyID           string `json:"key_id"`
		Summary         string `json:"summary"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &prep); err != nil {
		t.Fatal(err)
	}
	canon, err := base64.StdEncoding.DecodeString(prep.Statement)
	if err != nil {
		t.Fatal(err)
	}
	stmt, err := attest.ParseStatement(canon)
	if err != nil {
		t.Fatalf("prepared statement: %v", err)
	}
	if stmt.Kind != attest.KindEnrol || stmt.Operator != "alice" || stmt.KeyID != attest.KeyID(pub) || prep.KeyID != stmt.KeyID {
		t.Errorf("prepared statement = %+v (key_id %q)", stmt, prep.KeyID)
	}
	if prep.PayloadType != attest.PayloadType || len(prep.StatementSHA256) != 64 || prep.Summary == "" {
		t.Errorf("prepare response = %+v", prep)
	}

	env := attest.Envelope{
		PayloadType: prep.PayloadType,
		Payload:     prep.Statement,
		Signatures: []attest.Signature{{
			KeyID: prep.KeyID,
			Sig:   base64.StdEncoding.EncodeToString(ed25519.Sign(priv, attest.PAE(prep.PayloadType, canon))),
		}},
	}
	rec = postJSON(t, h, base, map[string]any{"alg": "ed25519", "public_key": pubB64, "label": "browser", "proof": env})
	if rec.Code != http.StatusCreated {
		t.Fatalf("enrol with the prepared proof = %d: %s", rec.Code, rec.Body.String())
	}

	for name, tc := range map[string]struct {
		path string
		body any
		want int
	}{
		"bad id":           {"/api/operators/x/keys/prepare", map[string]any{"public_key": pubB64}, http.StatusBadRequest},
		"bad body":         {base + "/prepare", "not an object", http.StatusBadRequest},
		"short key":        {base + "/prepare", map[string]any{"public_key": "AAAA"}, http.StatusBadRequest},
		"unknown operator": {"/api/operators/999999/keys/prepare", map[string]any{"public_key": pubB64}, http.StatusNotFound},
	} {
		if rec := postJSON(t, h, tc.path, tc.body); rec.Code != tc.want {
			t.Errorf("%s: prepare = %d, want %d: %s", name, rec.Code, tc.want, rec.Body.String())
		}
	}

	if rec := postJSON(t, h, "/api/operators/"+strconv.FormatInt(op.ID, 10)+"/disable", map[string]any{}); rec.Code != http.StatusOK {
		t.Fatalf("disable = %d", rec.Code)
	}
	if rec := postJSON(t, h, base+"/prepare", map[string]any{"public_key": pubB64}); rec.Code != http.StatusConflict {
		t.Errorf("prepare for a disabled operator = %d, want 409", rec.Code)
	}
}
