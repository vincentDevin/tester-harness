package httpapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strconv"
	"testing"

	"go.uber.org/zap"

	"tester-harness/internal/attest"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/signoff"
	"tester-harness/internal/testkit/pgtest"
	"tester-harness/internal/testkit/signofftest"
)

func TestRoESignedSignoffAPI(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "signed-api", Target: "app.example.com", Status: pgdb.EngagementPlanned})
	if err != nil {
		t.Fatal(err)
	}
	roes := pgdb.NewRoEs(pool)
	if _, err := roes.SaveDraft(ctx, eng.ID, []byte(`{"scope":{"hostnames":["app.example.com"]}}`), "", "agent"); err != nil {
		t.Fatal(err)
	}
	_, keyID, priv := signofftest.Operator(t, pgdb.NewOperators(pool), "alice", 1)
	h := New(Deps{
		RoEs: roes, Signoffs: pgdb.NewSignoffs(pool),
		RoESigner: signoff.New(roes, noSessions{}, nil, nil, signoff.Policy{RequireSignature: true}, nil),
	}).Handler()
	base := "/api/engagements/" + strconv.FormatInt(eng.ID, 10)

	prepare := func(body string) (int, map[string]string) {
		rec := call(h, http.MethodPost, base+"/roe/signoff/prepare", body)
		var out map[string]string
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	for body, want := range map[string]int{
		`{`: http.StatusBadRequest,
		`{"operator":"alice","key_id":"` + keyID + `"}`:                  http.StatusBadRequest,
		`{"operator":"bob","key_id":"` + keyID + `","attestation":"ok"}`: http.StatusForbidden,
		`{"operator":"alice","key_id":"unknown","attestation":"ok"}`:     http.StatusForbidden,
	} {
		if code, _ := prepare(body); code != want {
			t.Errorf("prepare %s = %d, want %d", body, code, want)
		}
	}
	code, p := prepare(`{"operator":"alice","key_id":"` + keyID + `","attestation":"reviewed with the client"}`)
	if code != http.StatusOK || p["statement_sha256"] == "" || p["summary"] == "" || p["payload_type"] != attest.PayloadType {
		t.Fatalf("prepare = %d %v", code, p)
	}
	stmt, err := base64.StdEncoding.DecodeString(p["statement"])
	if err != nil {
		t.Fatal(err)
	}
	env := signofftest.Sign(t, priv, stmt)
	raw, _ := json.Marshal(map[string]any{"envelope": env})

	if code := call(h, http.MethodPost, base+"/roe/sign", `{"signed_by":"alice","attestation":"ok"}`).Code; code != http.StatusForbidden {
		t.Errorf("attested sign-off under REQUIRE_OPERATOR_SIGNATURE = %d, want 403", code)
	}
	both, _ := json.Marshal(map[string]any{"envelope": env, "signed_by": "alice"})
	if code := call(h, http.MethodPost, base+"/roe/sign", string(both)).Code; code != http.StatusBadRequest {
		t.Errorf("envelope and signed_by together = %d, want 400", code)
	}
	forged := env
	forged.Signatures = []attest.Signature{{KeyID: keyID, Sig: base64.StdEncoding.EncodeToString(make([]byte, 64))}}
	bad, _ := json.Marshal(map[string]any{"envelope": forged})
	if code := call(h, http.MethodPost, base+"/roe/sign", string(bad)).Code; code != http.StatusForbidden {
		t.Errorf("forged signature = %d, want 403", code)
	}

	// The draft changes after the operator signed: refused as stale.
	if _, err := roes.SaveDraft(ctx, eng.ID, []byte(`{"scope":{"hostnames":["app.example.com"]}}`), "changed", "agent"); err != nil {
		t.Fatal(err)
	}
	if code := call(h, http.MethodPost, base+"/roe/sign", string(raw)).Code; code != http.StatusConflict {
		t.Errorf("sign a changed draft = %d, want 409", code)
	}
	code, p = prepare(`{"operator":"alice","key_id":"` + keyID + `","attestation":"reviewed with the client"}`)
	if code != http.StatusOK {
		t.Fatalf("prepare again = %d", code)
	}
	stmt, _ = base64.StdEncoding.DecodeString(p["statement"])
	raw, _ = json.Marshal(map[string]any{"envelope": signofftest.Sign(t, priv, stmt)})
	rec := call(h, http.MethodPost, base+"/roe/sign", string(raw))
	if rec.Code != http.StatusOK {
		t.Fatalf("sign = %d %s", rec.Code, rec.Body.String())
	}
	var signed struct {
		RoE       pgdb.RoEDocument `json:"roe"`
		Signoff   *pgdb.Signoff    `json:"signoff"`
		Activated bool             `json:"activated"`
	}
	if json.Unmarshal(rec.Body.Bytes(), &signed) != nil || !signed.Activated || signed.RoE.Assurance != pgdb.AssuranceSigned ||
		signed.Signoff == nil || signed.Signoff.StatementSHA256 != p["statement_sha256"] {
		t.Errorf("sign response = %s", rec.Body.String())
	}

	var got struct {
		Current *pgdb.RoEDocument `json:"current"`
	}
	if rec := get(h, base+"/roe"); json.Unmarshal(rec.Body.Bytes(), &got) != nil || got.Current == nil ||
		got.Current.Assurance != pgdb.AssuranceSigned || got.Current.KeyID != keyID || got.Current.SignedBy != "alice" {
		t.Errorf("GET roe = %s", rec.Body.String())
	}
	var list []pgdb.Signoff
	if rec := get(h, base+"/signoffs"); rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &list) != nil || len(list) != 1 || list[0].KeyID != keyID {
		t.Errorf("GET signoffs = %d %s", rec.Code, rec.Body.String())
	}
	if code := get(h, "/api/engagements/x/signoffs").Code; code != http.StatusBadRequest {
		t.Errorf("signoffs bad id = %d", code)
	}
	if code, _ := prepare(`{"operator":"alice","key_id":"` + keyID + `","attestation":"ok"}`); code != http.StatusNotFound {
		t.Errorf("prepare with no draft = %d, want 404", code)
	}
}

func TestRoESignoffAPIWithoutPostgres(t *testing.T) {
	h := New(Deps{}).Handler()
	if code := call(h, http.MethodPost, "/api/engagements/1/roe/signoff/prepare", `{}`).Code; code != http.StatusServiceUnavailable {
		t.Errorf("prepare = %d, want 503", code)
	}
	if code := call(h, http.MethodPost, "/api/engagements/x/roe/signoff/prepare", `{}`).Code; code != http.StatusBadRequest {
		t.Errorf("prepare bad id = %d, want 400", code)
	}
	if code := get(h, "/api/engagements/1/signoffs").Code; code != http.StatusServiceUnavailable {
		t.Errorf("signoffs = %d, want 503", code)
	}
}
