package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/retest"
	"tester-harness/internal/roe"
)

type stubRetests struct {
	err     error
	opened  []int64
	by      string
	secrets map[string]string
	runs    map[int64]pgdb.RetestRun
	results []pgdb.RetestResult
	readErr error
}

func (s *stubRetests) Open(_ context.Context, baselineID int64, ids []int64, by string) (pgdb.RetestRun, pgdb.RoEDocument, error) {
	s.opened, s.by = ids, by
	return pgdb.RetestRun{ID: 5, BaselineEngagementID: baselineID, RetestEngagementID: 20, FindingIDs: ids}, pgdb.RoEDocument{ID: 40, Version: 1}, s.err
}

func (s *stubRetests) Start(_ context.Context, _ int64, secrets map[string]string) error {
	s.secrets = secrets
	return s.err
}

func (s *stubRetests) Get(_ context.Context, id int64) (pgdb.RetestRun, error) {
	run, ok := s.runs[id]
	if !ok {
		return pgdb.RetestRun{}, pgdb.ErrNotFound
	}
	return run, nil
}

func (s *stubRetests) Results(context.Context, int64) ([]pgdb.RetestResult, error) {
	return s.results, s.readErr
}

func (s *stubRetests) ForEngagement(context.Context, int64) ([]pgdb.RetestRun, error) {
	var out []pgdb.RetestRun
	for _, r := range s.runs {
		out = append(out, r)
	}
	return out, s.readErr
}

type recordedBus struct {
	events.Bus
	published []events.ActivityEvent
}

func (b *recordedBus) Publish(ev events.ActivityEvent) { b.published = append(b.published, ev) }

func TestRetestOpenEndpoint(t *testing.T) {
	stub, bus := &stubRetests{}, &recordedBus{}
	h := New(Deps{Retests: stub, RetestRuns: stub, Bus: bus, Logger: zap.NewNop()}).Handler()

	rec := postJSON(t, h, "/api/engagements/3/retests", map[string]any{"finding_ids": []int64{1, 2}, "requested_by": "alice"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("open = %d %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Retest   pgdb.RetestRun   `json:"retest"`
		RoEDraft pgdb.RoEDocument `json:"roe_draft"`
		Next     string           `json:"next"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Retest.RetestEngagementID != 20 || body.RoEDraft.ID != 40 || !strings.Contains(body.Next, "starts by itself") {
		t.Errorf("body = %+v", body)
	}
	if !slices.Equal(stub.opened, []int64{1, 2}) || stub.by != "alice" {
		t.Errorf("opened %v by %q", stub.opened, stub.by)
	}
	if len(bus.published) != 1 || bus.published[0].Type != events.TypeRetestOpened || bus.published[0].Source != events.SourceOperator {
		t.Errorf("published %+v, want one retest_opened by the operator", bus.published)
	}
	if rec := postJSON(t, h, "/api/engagements/3/retests", map[string]any{}); rec.Code != http.StatusCreated || stub.by != "operator" {
		t.Errorf("an anonymous retest = %d by %q", rec.Code, stub.by)
	}

	for err, code := range map[error]int{
		pgdb.ErrNotFound:               http.StatusNotFound,
		retest.ErrNotRetestable:        http.StatusBadRequest,
		roe.ErrInvalid:                 http.StatusBadRequest,
		retest.ErrNoSignedBaseline:     http.StatusConflict,
		retest.ErrNothingToRetest:      http.StatusConflict,
		pgdb.ErrRetestUnauthorized:     http.StatusConflict,
		errors.New("the store failed"): http.StatusInternalServerError,
	} {
		stub.err = err
		if rec := postJSON(t, h, "/api/engagements/3/retests", map[string]any{}); rec.Code != code {
			t.Errorf("%v = %d, want %d", err, rec.Code, code)
		}
	}
	if rec := postJSON(t, h, "/api/engagements/x/retests", map[string]any{}); rec.Code != http.StatusBadRequest {
		t.Errorf("a bad id = %d", rec.Code)
	}
	bad := httptest.NewRecorder()
	h.ServeHTTP(bad, httptest.NewRequest(http.MethodPost, "/api/engagements/3/retests", strings.NewReader("{")))
	if bad.Code != http.StatusBadRequest {
		t.Errorf("a bad body = %d", bad.Code)
	}
}

func TestRetestReadAndStartEndpoints(t *testing.T) {
	stub := &stubRetests{
		runs: map[int64]pgdb.RetestRun{
			5: {ID: 5, RetestEngagementID: 20, Status: pgdb.RetestPending, NeedsSecrets: []string{"PASSWORD"}},
		},
		results: []pgdb.RetestResult{{RunID: 5, FindingID: 1, Outcome: pgdb.RetestOutcomeInconclusive}},
	}
	h := New(Deps{Retests: stub, RetestRuns: stub, Logger: zap.NewNop()}).Handler()

	rec := get(h, "/api/retests/5")
	var got struct {
		Retest  pgdb.RetestRun      `json:"retest"`
		Results []pgdb.RetestResult `json:"results"`
		Next    string              `json:"next"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); rec.Code != 200 || err != nil {
		t.Fatalf("get = %d %s", rec.Code, rec.Body.String())
	}
	if got.Retest.ID != 5 || len(got.Results) != 1 || !strings.Contains(got.Next, "PASSWORD") {
		t.Errorf("get = %+v", got)
	}
	if rec := get(h, "/api/engagements/3/retests"); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"retests":[{"id":5`) {
		t.Errorf("list = %d %s", rec.Code, rec.Body.String())
	}

	rec = postJSON(t, h, "/api/retests/5/start", map[string]any{"secrets": map[string]string{"PASSWORD": "s3cret"}})
	if rec.Code != http.StatusAccepted || stub.secrets["PASSWORD"] != "s3cret" {
		t.Fatalf("start = %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "s3cret") {
		t.Error("the start echoed a secret")
	}
	for err, code := range map[error]int{
		retest.ErrSecretsMissing: http.StatusBadRequest,
		retest.ErrRoEUnsigned:    http.StatusConflict,
		pgdb.ErrRetestNotPending: http.StatusConflict,
	} {
		stub.err = err
		if rec := postJSON(t, h, "/api/retests/5/start", map[string]any{}); rec.Code != code {
			t.Errorf("start %v = %d, want %d", err, rec.Code, code)
		}
	}
	stub.err = nil
	if rec := postJSON(t, h, "/api/retests/6/start", map[string]any{}); rec.Code != http.StatusNotFound {
		t.Errorf("a run started but gone = %d", rec.Code)
	}

	stub.runs[5] = pgdb.RetestRun{ID: 5, Status: pgdb.RetestFinished}
	if rec := get(h, "/api/retests/5"); !strings.Contains(rec.Body.String(), `"next":""`) {
		t.Errorf("a finished run still waits: %s", rec.Body.String())
	}
	for path, code := range map[string]int{
		"/api/retests/9":             http.StatusNotFound,
		"/api/retests/x":             http.StatusBadRequest,
		"/api/engagements/x/retests": http.StatusBadRequest,
	} {
		if rec := get(h, path); rec.Code != code {
			t.Errorf("%s = %d, want %d", path, rec.Code, code)
		}
	}
	if rec := postJSON(t, h, "/api/retests/x/start", map[string]any{}); rec.Code != http.StatusBadRequest {
		t.Errorf("start a bad id = %d", rec.Code)
	}
	bad := httptest.NewRecorder()
	h.ServeHTTP(bad, httptest.NewRequest(http.MethodPost, "/api/retests/5/start", strings.NewReader("{")))
	if bad.Code != http.StatusBadRequest {
		t.Errorf("start a bad body = %d", bad.Code)
	}
	stub.readErr = errors.New("the store failed")
	for _, path := range []string{"/api/retests/5", "/api/engagements/3/retests"} {
		if rec := get(h, path); rec.Code != http.StatusInternalServerError {
			t.Errorf("%s with the store failing = %d", path, rec.Code)
		}
	}

	bare := New(Deps{Logger: zap.NewNop()}).Handler()
	for _, rec := range []*httptest.ResponseRecorder{
		get(bare, "/api/retests/5"), get(bare, "/api/engagements/3/retests"),
		postJSON(t, bare, "/api/engagements/3/retests", map[string]any{}), postJSON(t, bare, "/api/retests/5/start", map[string]any{}),
	} {
		if rec.Code != http.StatusServiceUnavailable {
			t.Errorf("without Postgres = %d %s", rec.Code, rec.Body.String())
		}
	}
}
