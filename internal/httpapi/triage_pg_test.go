package httpapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/testkit/signofftest"
)

func TestTriageRoutes(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newPGFixture(t)
	var id int64
	if err := f.pool.QueryRow(ctx, `INSERT INTO harness.vulnerabilities (engagement_id, target_id, title, severity, fingerprint)
		SELECT id, target_id, 'Weak TLS', 'low', 'fp-tls' FROM harness.engagements WHERE id = $1 RETURNING id`, f.eng.ID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	_, keyID, priv := signofftest.Operator(t, pgdb.NewOperators(f.pool), "alice", 1)
	deps := f.deps
	deps.RequireOperatorSignature = true
	h := New(deps).Handler()
	base := "/api/vulnerabilities/" + strconv.FormatInt(id, 10)

	for name, tc := range map[string]struct {
		method, path, body string
		code               int
	}{
		"bad id":            {http.MethodPatch, "/api/vulnerabilities/x", `{}`, http.StatusBadRequest},
		"broken body":       {http.MethodPatch, base, `{`, http.StatusBadRequest},
		"no status":         {http.MethodPatch, base, `{"by":"alice"}`, http.StatusBadRequest},
		"nobody":            {http.MethodPatch, base, `{"status":"confirmed"}`, http.StatusBadRequest},
		"envelope and name": {http.MethodPatch, base, `{"status":"confirmed","by":"a","envelope":{}}`, http.StatusBadRequest},
		"envelope assigns":  {http.MethodPatch, base, `{"status":"confirmed","owner":"ops","envelope":{}}`, http.StatusBadRequest},
		"bad due date":      {http.MethodPatch, base, `{"due_date":"soon","by":"a"}`, http.StatusBadRequest},
		"history bad id":    {http.MethodGet, "/api/vulnerabilities/x/history", ``, http.StatusBadRequest},
		"history unknown":   {http.MethodGet, "/api/vulnerabilities/999999/history", ``, http.StatusNotFound},
		"list bad due_by":   {http.MethodGet, "/api/vulnerabilities?due_by=soon", ``, http.StatusBadRequest},
		"unknown":           {http.MethodPatch, "/api/vulnerabilities/999999", `{"status":"confirmed","by":"a"}`, http.StatusNotFound},
		"illegal move":      {http.MethodPatch, base, `{"status":"bogus","by":"a"}`, http.StatusConflict},
		"typed dismissal":   {http.MethodPatch, base, `{"status":"false_positive","by":"alice"}`, http.StatusForbidden},
		"prepare bad id":    {http.MethodPost, "/api/vulnerabilities/x/triage/prepare", `{}`, http.StatusBadRequest},
		"prepare broken":    {http.MethodPost, base + "/triage/prepare", `{`, http.StatusBadRequest},
		"prepare unsigned":  {http.MethodPost, base + "/triage/prepare", `{"operator":"alice","key_id":"` + keyID + `","to":"confirmed"}`, http.StatusConflict},
		"prepare unknown":   {http.MethodPost, "/api/vulnerabilities/999999/triage/prepare", `{"operator":"alice","key_id":"k","to":"false_positive"}`, http.StatusNotFound},
	} {
		if rec := call(h, tc.method, tc.path, tc.body); rec.Code != tc.code {
			t.Errorf("%s = %d %s, want %d", name, rec.Code, rec.Body, tc.code)
		}
	}

	// A move that is not signed goes through by name, signatures required or not.
	if rec := call(h, http.MethodPatch, base, `{"status":"confirmed","by":"alice","note":"reproduced"}`); rec.Code != http.StatusOK {
		t.Fatalf("typed confirm = %d %s", rec.Code, rec.Body)
	}
	rec := call(h, http.MethodPost, base+"/triage/prepare", `{"operator":"alice","key_id":"`+keyID+`","to":"false_positive","note":"banner only"}`)
	var p map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &p); rec.Code != http.StatusOK || err != nil || p["statement"] == "" {
		t.Fatalf("prepare = %d %s", rec.Code, rec.Body)
	}
	stmt, _ := base64.StdEncoding.DecodeString(p["statement"])
	env, _ := json.Marshal(signofftest.Sign(t, priv, stmt))
	if rec := call(h, http.MethodPatch, base, `{"status":"false_positive","note":"other","envelope":`+string(env)+`}`); rec.Code != http.StatusConflict {
		t.Errorf("a note other than the signed one = %d %s, want 409", rec.Code, rec.Body)
	}
	rec = call(h, http.MethodPatch, base, `{"status":"false_positive","note":"banner only","envelope":`+string(env)+`}`)
	var signed triageResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &signed); rec.Code != http.StatusOK || err != nil || len(signed.Events) != 1 ||
		signed.Events[0].SignoffID == nil || signed.Events[0].Actor != "alice" || signed.Finding.Status != "false_positive" {
		t.Fatalf("signed dismissal = %d %s", rec.Code, rec.Body)
	}

	bare := New(Deps{}).Handler()
	for _, c := range []struct{ method, path, body string }{
		{http.MethodPatch, base, `{"status":"open","by":"a"}`},
		{http.MethodGet, base + "/history", ``},
		{http.MethodPost, base + "/triage/prepare", `{}`},
	} {
		if rec := call(bare, c.method, c.path, c.body); rec.Code != http.StatusServiceUnavailable {
			t.Errorf("%s %s without Postgres = %d", c.method, c.path, rec.Code)
		}
	}
}

type triageResponse struct {
	Finding pgdb.Finding        `json:"finding"`
	Events  []pgdb.FindingEvent `json:"events"`
}

func TestAssignRoutes(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newPGFixture(t)
	var id int64
	if err := f.pool.QueryRow(ctx, `INSERT INTO harness.vulnerabilities (engagement_id, target_id, title, severity, fingerprint)
		SELECT id, target_id, 'Open redirect', 'medium', 'fp-redirect' FROM harness.engagements WHERE id = $1 RETURNING id`, f.eng.ID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	bus := events.NewMemBusWithDrain(nil, 16, events.DrainConfig{}, zap.NewNop())
	deps := f.deps
	deps.Bus = bus
	h := New(deps).Handler()
	base := "/api/vulnerabilities/" + strconv.FormatInt(id, 10)

	rec := call(h, http.MethodPatch, base, `{"status":"confirmed","owner":"Web team","due_date":"2000-01-31","by":"alice","note":"triaged"}`)
	var got triageResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); rec.Code != http.StatusOK || err != nil || len(got.Events) != 3 ||
		got.Finding.Owner != "Web team" || got.Finding.Status != "confirmed" || got.Finding.DueDate == nil {
		t.Fatalf("triage and assign = %d %s", rec.Code, rec.Body)
	}
	if moved := bus.Recent(events.Filter{Type: events.TypeFindingStatusChanged}); len(moved) != 1 || moved[0].Payload["to"] != "confirmed" {
		t.Errorf("finding_status_changed = %+v", moved)
	}
	assigned := bus.Recent(events.Filter{Type: events.TypeFindingAssigned})
	if len(assigned) != 2 || assigned[0].Payload["field"] != "owner" || assigned[1].Payload["to"] != "2000-01-31" {
		t.Errorf("finding_assigned = %+v", assigned)
	}
	if rec := call(h, http.MethodPatch, base, `{"owner":"","by":"bob"}`); rec.Code != http.StatusOK {
		t.Fatalf("clear owner = %d %s", rec.Code, rec.Body)
	}
	if last := bus.Recent(events.Filter{Type: events.TypeFindingAssigned}); len(last) != 3 || !strings.Contains(last[2].Title, "cleared") {
		t.Errorf("cleared owner event = %+v", last)
	}

	rec = call(h, http.MethodGet, base+"/history", ``)
	var hist struct {
		FindingID int64               `json:"finding_id"`
		Events    []pgdb.FindingEvent `json:"events"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &hist); rec.Code != http.StatusOK || err != nil || hist.FindingID != id || len(hist.Events) != 4 ||
		hist.Events[3].FromValue != "Web team" || hist.Events[3].Actor != "bob" {
		t.Fatalf("history = %d %s", rec.Code, rec.Body)
	}

	eng := strconv.FormatInt(f.eng.ID, 10)
	for query, want := range map[string]int{
		"overdue=true":      1,
		"due_by=2000-01-31": 1,
		"due_by=2000-01-30": 0,
		"owner=nobody":      0,
		"status=confirmed":  1,
	} {
		rec := call(h, http.MethodGet, "/api/vulnerabilities?engagement_id="+eng+"&"+query, ``)
		var list struct {
			Total int `json:"total"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &list); rec.Code != http.StatusOK || err != nil || list.Total != want {
			t.Errorf("%s = %d %s, want total %d", query, rec.Code, rec.Body, want)
		}
	}
}
