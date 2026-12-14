package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
)

func TestCheckpointsAPI(t *testing.T) {
	t.Parallel()
	f := newAuthzFixture(t)
	store := pgdb.NewCheckpoints(f.pool)
	f.h = New(Deps{Engagements: f.eng, Bus: f.bus, Loc: time.UTC, Checkpoints: store}).Handler()
	eng, err := f.eng.Start(f.ctx, pgdb.Engagement{Name: "checkpoints", Target: "app.example.com", Status: pgdb.EngagementInProgress})
	if err != nil {
		t.Fatal(err)
	}
	c, err := store.Open(f.ctx, pgdb.OpenCheckpointInput{EngagementID: eng.ID, Blocking: true, Title: "Pivot", Question: "Go deeper?", Options: []string{"yes", "no"}})
	if err != nil {
		t.Fatal(err)
	}
	if rec := call(f.h, http.MethodGet, fmt.Sprintf("/api/checkpoints?status=open&engagement_id=%d", eng.ID), ""); rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), `"title":"Pivot"`) {
		t.Errorf("list = %d %s", rec.Code, rec.Body)
	}
	path := fmt.Sprintf("/api/checkpoints/%d", c.ID)
	if rec := call(f.h, http.MethodGet, path, ""); rec.Code != http.StatusOK {
		t.Errorf("get = %d", rec.Code)
	}
	for name, tc := range map[string]struct {
		method, path, body string
		code               int
	}{
		"bad id":         {http.MethodGet, "/api/checkpoints/x", "", http.StatusBadRequest},
		"unknown":        {http.MethodGet, "/api/checkpoints/999999", "", http.StatusNotFound},
		"answer bad id":  {http.MethodPost, "/api/checkpoints/x/answer", `{}`, http.StatusBadRequest},
		"broken body":    {http.MethodPost, path + "/answer", `{`, http.StatusBadRequest},
		"nobody":         {http.MethodPost, path + "/answer", `{"answer":"yes"}`, http.StatusBadRequest},
		"not an option":  {http.MethodPost, path + "/answer", `{"choice":"maybe","answered_by":"alice"}`, http.StatusBadRequest},
		"answer unknown": {http.MethodPost, "/api/checkpoints/999999/answer", `{"answer":"x","answered_by":"alice"}`, http.StatusNotFound},
	} {
		if rec := call(f.h, tc.method, tc.path, tc.body); rec.Code != tc.code {
			t.Errorf("%s = %d %s, want %d", name, rec.Code, rec.Body, tc.code)
		}
	}
	rec := call(f.h, http.MethodPost, path+"/answer", `{"choice":"no","answer":"stay on the web tier","answered_by":"alice"}`)
	var got pgdb.Checkpoint
	if err := json.Unmarshal(rec.Body.Bytes(), &got); rec.Code != http.StatusOK || err != nil || got.Status != pgdb.CheckpointAnswered {
		t.Fatalf("answer = %d %s", rec.Code, rec.Body)
	}
	ev := f.bus.Recent(events.Filter{Type: events.TypeCheckpointAnswered})
	if len(ev) != 1 || ev[0].Payload["choice"] != "no" || len(ev[0].Payload["answer_sha256"].(string)) != 64 ||
		strings.Contains(fmt.Sprint(ev[0].Payload), "web tier") {
		t.Errorf("checkpoint_answered = %+v (the log carries the digest, not the text)", ev)
	}
	if rec := call(f.h, http.MethodPost, path+"/answer", `{"answer":"again","answered_by":"bob"}`); rec.Code != http.StatusConflict {
		t.Errorf("answer twice = %d", rec.Code)
	}

	bare := New(Deps{}).Handler()
	if rec := call(bare, http.MethodGet, "/api/checkpoints", ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"items":[]`) {
		t.Errorf("list without Postgres = %d %s", rec.Code, rec.Body)
	}
	for _, tc := range []struct{ method, path string }{{http.MethodGet, "/api/checkpoints/1"}, {http.MethodPost, "/api/checkpoints/1/answer"}} {
		if rec := call(bare, tc.method, tc.path, `{}`); rec.Code != http.StatusServiceUnavailable {
			t.Errorf("%s %s without Postgres = %d", tc.method, tc.path, rec.Code)
		}
	}
}
