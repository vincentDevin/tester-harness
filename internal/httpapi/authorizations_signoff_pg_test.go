package httpapi

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/testkit/signofftest"
)

func TestAuthorizationSignedAttestationAPI(t *testing.T) {
	t.Parallel()
	f := newAuthzFixture(t)
	f.h = New(Deps{
		Engagements: f.eng, Authorizations: pgdb.NewAuthorizations(f.pool), Bus: f.bus, Loc: time.UTC,
		RequireOperatorSignature: true,
	}).Handler()
	_, keyID, priv := signofftest.Operator(t, pgdb.NewOperators(f.pool), "alice", 1)

	const doc = "%PDF the signed master services agreement"
	sum := sha256.Sum256([]byte(doc))
	digest := hex.EncodeToString(sum[:])
	prepare := func(body map[string]string) (int, map[string]string) {
		rec := postJSON(t, f.h, "/api/authorizations/prepare", body)
		var out map[string]string
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	good := map[string]string{
		"operator": "alice", "key_id": keyID, "attestation": "checked against the contract",
		"document_sha256": digest, "client_name": "Acme", "valid_from": "2026-01-01", "valid_until": "2099-12-31",
	}
	with := func(k, v string) map[string]string {
		m := map[string]string{}
		for kk, vv := range good {
			m[kk] = vv
		}
		m[k] = v
		return m
	}
	for name, tc := range map[string]struct {
		body map[string]string
		code int
	}{
		"bad digest":       {with("document_sha256", "nothex"), http.StatusBadRequest},
		"bad valid_from":   {with("valid_from", "soon"), http.StatusBadRequest},
		"bad valid_until":  {with("valid_until", "later"), http.StatusBadRequest},
		"another operator": {with("operator", "bob"), http.StatusForbidden},
	} {
		if code, _ := prepare(tc.body); code != tc.code {
			t.Errorf("prepare %s = %d, want %d", name, code, tc.code)
		}
	}
	if rec := call(f.h, http.MethodPost, "/api/authorizations/prepare", "{"); rec.Code != http.StatusBadRequest {
		t.Errorf("prepare with a broken body = %d", rec.Code)
	}

	code, p := prepare(good)
	if code != http.StatusOK || p["statement_sha256"] == "" || p["summary"] == "" {
		t.Fatalf("prepare = %d %v", code, p)
	}
	stmt, _ := base64.StdEncoding.DecodeString(p["statement"])
	envJSON, _ := json.Marshal(signofftest.Sign(t, priv, stmt))
	fields := map[string]string{
		"title": "MSA", "client_name": "Acme", "valid_from": "2026-01-01", "valid_until": "2099-12-31", "envelope": string(envJSON),
	}

	if rec := f.upload(t, doc, map[string]string{"title": "MSA", "client_name": "Acme", "attested_by": "alice"}); rec.Code != http.StatusForbidden {
		t.Errorf("typed attestation under REQUIRE_OPERATOR_SIGNATURE = %d, want 403", rec.Code)
	}
	both := map[string]string{"attested_by": "alice"}
	for k, v := range fields {
		both[k] = v
	}
	if rec := f.upload(t, doc, both); rec.Code != http.StatusBadRequest {
		t.Errorf("envelope and attested_by together = %d, want 400", rec.Code)
	}
	broken := map[string]string{}
	for k, v := range fields {
		broken[k] = v
	}
	broken["envelope"] = "{not json"
	if rec := f.upload(t, doc, broken); rec.Code != http.StatusBadRequest {
		t.Errorf("broken envelope = %d, want 400", rec.Code)
	}
	if rec := f.upload(t, "%PDF some other file", fields); rec.Code != http.StatusConflict {
		t.Errorf("bytes that do not match the signed digest = %d, want 409: %s", rec.Code, rec.Body.String())
	}

	rec := f.upload(t, doc, fields)
	if rec.Code != http.StatusCreated {
		t.Fatalf("signed upload = %d %s", rec.Code, rec.Body.String())
	}
	v := decodeView(t, rec)
	if v.Assurance != pgdb.AssuranceSigned || v.KeyID != keyID || v.AttestedBy != "alice" || v.SignoffID == nil || !v.InForce {
		t.Errorf("signed authorization = %+v", v)
	}
	list := mustOK[map[string]any](t, f.h, "/api/authorizations")
	items, _ := list["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["assurance"] != pgdb.AssuranceSigned {
		t.Errorf("list = %v", list)
	}
}

func TestAuthorizationPrepareWithoutPostgres(t *testing.T) {
	h := New(Deps{}).Handler()
	if rec := call(h, http.MethodPost, "/api/authorizations/prepare", `{}`); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("prepare = %d, want 503", rec.Code)
	}
}
