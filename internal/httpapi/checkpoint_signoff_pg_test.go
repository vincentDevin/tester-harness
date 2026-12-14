package httpapi

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/testkit/signofftest"
)

func TestCheckpointSignedAnswerAPI(t *testing.T) {
	t.Parallel()
	f := newAuthzFixture(t)
	store := pgdb.NewCheckpoints(f.pool)
	f.h = New(Deps{Engagements: f.eng, Bus: f.bus, Loc: time.UTC, Checkpoints: store, RequireOperatorSignature: true}).Handler()
	_, keyID, priv := signofftest.Operator(t, pgdb.NewOperators(f.pool), "alice", 1)
	eng, err := f.eng.Start(f.ctx, pgdb.Engagement{Name: "signed-answers", Target: "app.example.com", Status: pgdb.EngagementInProgress})
	if err != nil {
		t.Fatal(err)
	}
	blocking, _ := store.Open(f.ctx, pgdb.OpenCheckpointInput{EngagementID: eng.ID, Blocking: true, Title: "Pivot", Question: "Go deeper?"})
	casual, _ := store.Open(f.ctx, pgdb.OpenCheckpointInput{EngagementID: eng.ID, Title: "FYI", Question: "Seen the banner?"})
	path := fmt.Sprintf("/api/checkpoints/%d/answer", blocking.ID)

	if rec := call(f.h, http.MethodPost, path, `{"answer":"stay","answered_by":"alice"}`); rec.Code != http.StatusForbidden ||
		!strings.Contains(rec.Body.String(), "accountability floor") {
		t.Errorf("typed answer to a blocking checkpoint under REQUIRE_OPERATOR_SIGNATURE = %d %s", rec.Code, rec.Body)
	}
	if rec := call(f.h, http.MethodPost, fmt.Sprintf("/api/checkpoints/%d/answer", casual.ID), `{"answer":"yes","answered_by":"alice"}`); rec.Code != http.StatusOK {
		t.Errorf("typed answer to a non-blocking checkpoint = %d %s", rec.Code, rec.Body)
	}

	rec := call(f.h, http.MethodPost, path+"/prepare", `{"operator":"alice","key_id":"`+keyID+`","answer":"stay"}`)
	var p map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &p); rec.Code != http.StatusOK || err != nil || p["statement"] == "" {
		t.Fatalf("prepare = %d %s", rec.Code, rec.Body)
	}
	stmt, _ := base64.StdEncoding.DecodeString(p["statement"])
	env, _ := json.Marshal(signofftest.Sign(t, priv, stmt))
	if rec := call(f.h, http.MethodPost, path, `{"answer":"stay","answered_by":"alice","envelope":`+string(env)+`}`); rec.Code != http.StatusBadRequest {
		t.Errorf("envelope and answered_by = %d", rec.Code)
	}
	if rec := call(f.h, http.MethodPost, path, `{"answer":"go","envelope":`+string(env)+`}`); rec.Code != http.StatusConflict {
		t.Errorf("an answer other than the signed one = %d %s", rec.Code, rec.Body)
	}
	rec = call(f.h, http.MethodPost, path, `{"answer":"stay","envelope":`+string(env)+`}`)
	var got pgdb.Checkpoint
	if err := json.Unmarshal(rec.Body.Bytes(), &got); rec.Code != http.StatusOK || err != nil || got.SignoffID == nil || got.AnsweredBy != "alice" {
		t.Fatalf("signed answer = %d %s", rec.Code, rec.Body)
	}
	answered := f.bus.Recent(events.Filter{Type: events.TypeCheckpointAnswered})
	if len(answered) != 2 || answered[1].Payload["signoff_id"] != *got.SignoffID {
		t.Errorf("checkpoint_answered = %+v", answered)
	}
	for name, tc := range map[string]struct {
		path, body string
		code       int
	}{
		"prepare bad id":      {"/api/checkpoints/x/answer/prepare", `{}`, http.StatusBadRequest},
		"prepare broken body": {path + "/prepare", `{`, http.StatusBadRequest},
		"prepare closed":      {path + "/prepare", `{"operator":"alice","key_id":"` + keyID + `"}`, http.StatusConflict},
		"prepare unknown":     {"/api/checkpoints/999999/answer/prepare", `{"operator":"alice","key_id":"` + keyID + `"}`, http.StatusNotFound},
	} {
		if rec := call(f.h, http.MethodPost, tc.path, tc.body); rec.Code != tc.code {
			t.Errorf("%s = %d %s, want %d", name, rec.Code, rec.Body, tc.code)
		}
	}
	if rec := call(New(Deps{}).Handler(), http.MethodPost, path+"/prepare", `{}`); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("prepare without Postgres = %d", rec.Code)
	}
}
