package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"testing"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/signoff"
	"tester-harness/internal/testkit/pgtest"
)

type noSessions struct{}

func (noSessions) RebindEngagement(int64, sandbox.EngagementState) int { return 0 }

func TestRoEAPI(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "roe-api", Target: "app.example.com", Status: pgdb.EngagementPlanned})
	if err != nil {
		t.Fatal(err)
	}
	roes := pgdb.NewRoEs(pool)
	h := New(Deps{RoEs: roes, RoESigner: signoff.New(roes, noSessions{}, nil, nil, signoff.Policy{}, nil)}).Handler()
	base := "/api/engagements/" + strconv.FormatInt(eng.ID, 10) + "/roe"

	var got struct {
		Current  *pgdb.RoEDocument  `json:"current"`
		Draft    *pgdb.RoEDocument  `json:"draft"`
		Versions []pgdb.RoEDocument `json:"versions"`
	}
	if rec := get(h, base); rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &got) != nil || got.Current != nil || got.Draft != nil || len(got.Versions) != 0 {
		t.Fatalf("empty GET = %d %s", rec.Code, rec.Body.String())
	}
	draft := func(body string) int { return call(h, http.MethodPut, base+"/draft", body).Code }
	for body, want := range map[string]int{
		`{`:                          http.StatusBadRequest,
		`{"document":{"scopes":{}}}`: http.StatusBadRequest,
		`{"document":{"scope":{"hostnames":["draft.example.com"]}},"narrative":"operator pass"}`: http.StatusOK,
	} {
		if code := draft(body); code != want {
			t.Errorf("PUT draft %s = %d, want %d", body, code, want)
		}
	}
	if code := call(h, http.MethodPut, "/api/engagements/999999/roe/draft", `{"document":{}}`).Code; code != http.StatusNotFound {
		t.Errorf("PUT draft on an unknown engagement = %d, want 404", code)
	}
	if code := call(h, http.MethodPost, "/api/engagements/999999/roe/sign", `{"signed_by":"op","attestation":"ok"}`).Code; code != http.StatusNotFound {
		t.Errorf("sign an unknown engagement = %d, want 404", code)
	}
	if d, err := roes.Draft(ctx, eng.ID); err != nil || d.DraftedBy != "operator" || d.Narrative != "operator pass" {
		t.Errorf("operator draft = %+v, %v", d, err)
	}
	sign := func(body string) int { return call(h, http.MethodPost, base+"/sign", body).Code }
	if _, err := roes.SaveDraft(ctx, eng.ID, []byte(`{"scope":{}}`), "", "agent"); err != nil {
		t.Fatal(err)
	}
	if code := sign(`{"signed_by":"op","attestation":"ok"}`); code != http.StatusBadRequest {
		t.Errorf("sign an empty scope = %d, want 400", code)
	}
	if _, err := roes.SaveDraft(ctx, eng.ID, []byte(`{"scope":{"hostnames":["app.example.com"]}}`), "", "agent"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{`{`, `{"signed_by":"op"}`} {
		if code := sign(bad); code != http.StatusBadRequest {
			t.Errorf("sign %s = %d, want 400", bad, code)
		}
	}
	rec := call(h, http.MethodPost, base+"/sign", `{"signed_by":"op","attestation":"reviewed with the client"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("sign = %d %s", rec.Code, rec.Body.String())
	}
	var signed struct {
		RoE        pgdb.RoEDocument `json:"roe"`
		Engagement pgdb.Engagement  `json:"engagement"`
		Activated  bool             `json:"activated"`
	}
	if json.Unmarshal(rec.Body.Bytes(), &signed) != nil || !signed.Activated || signed.RoE.ContentHash == "" || signed.Engagement.Status != pgdb.EngagementInProgress {
		t.Errorf("sign response = %s", rec.Body.String())
	}
	if rec := get(h, base); json.Unmarshal(rec.Body.Bytes(), &got) != nil || got.Current == nil || got.Current.ID != signed.RoE.ID || got.Draft != nil {
		t.Errorf("GET after sign = %s", rec.Body.String())
	}

	if _, err := engs.Finish(ctx, eng.ID, "complete", nil); err != nil {
		t.Fatal(err)
	}
	if code := sign(`{"signed_by":"op","attestation":"x"}`); code != http.StatusConflict {
		t.Errorf("sign a finished engagement = %d, want 409", code)
	}
	if code := draft(`{"document":{}}`); code != http.StatusConflict {
		t.Errorf("draft on a finished engagement = %d, want 409", code)
	}
	if code := call(h, http.MethodPost, "/api/engagements/x/roe/sign", `{}`).Code; code != http.StatusBadRequest {
		t.Errorf("bad id = %d", code)
	}
}

func TestRoEAPIWithoutPostgres(t *testing.T) {
	h := New(Deps{}).Handler()
	if code := get(h, "/api/engagements/1/roe").Code; code != http.StatusServiceUnavailable {
		t.Errorf("GET = %d, want 503", code)
	}
	if code := call(h, http.MethodPost, "/api/engagements/1/roe/sign", `{"signed_by":"op","attestation":"x"}`).Code; code != http.StatusServiceUnavailable {
		t.Errorf("sign = %d, want 503", code)
	}
	if code := call(h, http.MethodPut, "/api/engagements/1/roe/draft", `{"document":{}}`).Code; code != http.StatusServiceUnavailable {
		t.Errorf("PUT draft = %d, want 503", code)
	}
	if code := call(h, http.MethodPut, "/api/engagements/x/roe/draft", `{}`).Code; code != http.StatusBadRequest {
		t.Errorf("PUT draft bad id = %d, want 400", code)
	}
	if code := get(h, "/api/engagements/x/roe").Code; code != http.StatusBadRequest {
		t.Errorf("bad id = %d, want 400", code)
	}
}
