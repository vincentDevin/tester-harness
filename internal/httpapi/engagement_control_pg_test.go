package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"testing"

	"go.uber.org/zap"

	"tester-harness/internal/control"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/testkit/pgtest"
)

type controlSessions struct{ held []bool }

func (s *controlSessions) RebindEngagement(_ int64, st sandbox.EngagementState) int {
	s.held = append(s.held, st.Held)
	return 1
}
func (s *controlSessions) UnbindEngagement(int64) int { return 1 }

func TestEngagementControlAPI(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "brake-api", Target: "app.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	sessions := &controlSessions{}
	h := New(Deps{Control: control.New(engs, sessions, nil, nil, nil, nil)}).Handler()
	base := "/api/engagements/" + strconv.FormatInt(eng.ID, 10)
	hold := func(body string) (int, pgdb.Engagement) {
		rec := call(h, http.MethodPost, base+"/hold", body)
		var out pgdb.Engagement
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	// Stopping never waits on paperwork: an empty body holds.
	if code, out := hold(""); code != http.StatusOK || out.HeldAt == nil || out.HeldBy != "operator" {
		t.Fatalf("empty-body hold = %d %+v", code, out)
	}
	if code, _ := hold(`{"reason":"again"}`); code != http.StatusConflict {
		t.Errorf("hold a held engagement = %d, want 409", code)
	}
	if rec := call(h, http.MethodDelete, base+"/hold", `{"released_by":"alice"}`); rec.Code != http.StatusOK {
		t.Fatalf("release = %d %s", rec.Code, rec.Body.String())
	}
	if rec := call(h, http.MethodDelete, base+"/hold", ``); rec.Code != http.StatusConflict {
		t.Errorf("release an unheld engagement = %d, want 409", rec.Code)
	}
	if code, out := hold(`{"reason":"client asked","held_by":"alice","stop_running":true}`); code != http.StatusOK || out.HoldReason != "client asked" || out.HeldBy != "alice" {
		t.Errorf("hold = %d %+v", code, out)
	}
	if len(sessions.held) != 3 || !sessions.held[0] || sessions.held[1] || !sessions.held[2] {
		t.Errorf("sessions rebound held = %v", sessions.held)
	}
	rec := call(h, http.MethodPost, base+"/abort", `{"reason":"scope breach","aborted_by":"alice"}`)
	var aborted pgdb.Engagement
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &aborted) != nil || aborted.Status != pgdb.EngagementAborted {
		t.Fatalf("abort = %d %s", rec.Code, rec.Body.String())
	}
	for path, method := range map[string]string{base + "/abort": http.MethodPost, base + "/hold": http.MethodPost} {
		if code := call(h, method, path, `{}`).Code; code != http.StatusConflict {
			t.Errorf("%s %s on an aborted engagement = %d, want 409", method, path, code)
		}
	}
	for path, want := range map[string]int{
		"/api/engagements/999999/hold": http.StatusNotFound,
		"/api/engagements/x/hold":      http.StatusBadRequest,
	} {
		if code := call(h, http.MethodPost, path, `{}`).Code; code != want {
			t.Errorf("POST %s = %d, want %d", path, code, want)
		}
	}
	if code := call(h, http.MethodPost, base+"/hold", `{`).Code; code != http.StatusBadRequest {
		t.Errorf("broken body = %d, want 400", code)
	}
	if code := call(New(Deps{}).Handler(), http.MethodPost, base+"/abort", ``).Code; code != http.StatusServiceUnavailable {
		t.Errorf("abort without Postgres = %d, want 503", code)
	}
}
