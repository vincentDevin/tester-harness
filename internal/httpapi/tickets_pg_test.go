package httpapi

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/redact"
	"tester-harness/internal/ticket"
)

// fakeTrackerToken stands in for a tracker token; it is not one.
const fakeTrackerToken = "aaaa-bbbb-aaaa-bbbb"

// fakeTracker is a webhook tracker that keeps the last request body it was
// sent and answers as set: a status and body, or a redirect.
type fakeTracker struct {
	srv   *httptest.Server
	calls atomic.Int32

	mu       sync.Mutex
	body     string
	status   int
	answer   string
	redirect string
}

func newFakeTracker(t *testing.T) *fakeTracker {
	t.Helper()
	ft := &fakeTracker{status: http.StatusOK, answer: `{"id": 7, "url": "https://tickets.example.com/7"}`}
	ft.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ft.calls.Add(1)
		raw, _ := io.ReadAll(r.Body)
		ft.mu.Lock()
		defer ft.mu.Unlock()
		ft.body = string(raw)
		if ft.redirect != "" {
			http.Redirect(w, r, ft.redirect, http.StatusTemporaryRedirect)
			return
		}
		w.WriteHeader(ft.status)
		_, _ = io.WriteString(w, ft.answer)
	}))
	t.Cleanup(ft.srv.Close)
	return ft
}

func (ft *fakeTracker) set(status int, answer, redirect string) {
	ft.mu.Lock()
	defer ft.mu.Unlock()
	ft.status, ft.answer, ft.redirect = status, answer, redirect
}

func (ft *fakeTracker) sent() string {
	ft.mu.Lock()
	defer ft.mu.Unlock()
	return ft.body
}

// ticketFixture is the API with one tracker, "servicedesk", and a finding.
func ticketFixture(t *testing.T, trackerURL string) (*pgFixture, http.Handler, *events.MemBus, int64) {
	t.Helper()
	f := newPGFixture(t)
	ctx := context.Background()
	due := time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC)
	id, _, err := f.deps.Engagements.RecordFinding(ctx, pgdb.RecordFindingInput{
		EngagementID: f.eng.ID, TargetID: f.eng.TargetID, Title: "Stored XSS in comments", Severity: "HIGH",
		Fingerprint: "fp-ticket", Status: "confirmed", Owner: "web team", DueDate: &due,
		Remediation: "Encode comments on output. The page also showed password=aaaa-bbbb.",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.deps.Priority.Recompute(ctx, id); err != nil {
		t.Fatal(err)
	}
	trackers, err := ticket.New([]ticket.Config{{Name: "servicedesk", Kind: ticket.KindWebhook, BaseURL: trackerURL + "/hooks/harness",
		TokenEnv: "TRACKER_TEST_TOKEN"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.deps.Report.SetPriority(f.deps.Priority)
	bus := events.NewMemBusWithDrain(nil, 10, events.DrainConfig{}, zap.NewNop())
	f.deps.Bus = bus
	f.deps.Trackers = trackers
	f.deps.Tickets = pgdb.NewFindingTickets(f.pool)
	f.deps.Redactor = redact.New(nil)
	f.deps.ConsoleURL = "https://harness.example.com/app/"
	return f, New(f.deps).Handler(), bus, id
}

// The preview is exactly what the tracker is sent; the filing sends only
// the ticket previewed, once.
func TestTicketPreviewIsWhatIsFiled(t *testing.T) {
	t.Setenv("TRACKER_TEST_TOKEN", fakeTrackerToken)
	ft := newFakeTracker(t)
	f, h, bus, id := ticketFixture(t, ft.srv.URL)
	created, stop := bus.Subscribe(events.Filter{Type: events.TypeTicketCreated})
	defer stop()
	base := "/api/vulnerabilities/" + strconv.FormatInt(id, 10)

	if got := wantItems(t, h, "/api/trackers", 1)[0]; got["name"] != "servicedesk" || got["kind"] != "webhook" || got["host"] != ft.srv.URL {
		t.Errorf("trackers = %+v", got)
	}

	rec := postJSON(t, h, base+"/ticket/preview", map[string]any{"tracker": "servicedesk"})
	if rec.Code != http.StatusOK {
		t.Fatalf("preview = %d: %s", rec.Code, rec.Body.String())
	}
	preview := decode[outgoing](t, rec)
	for _, want := range []string{"# Stored XSS in comments", "**Owner:** web team, due 2026-04-01", "## Remediation", "password=[REDACTED]",
		"[Finding #" + strconv.FormatInt(id, 10) + " in the console](https://harness.example.com/app/#/findings/" + strconv.FormatInt(id, 10) + ")"} {
		if !strings.Contains(preview.Body, want) {
			t.Errorf("the ticket's body is missing %q:\n%s", want, preview.Body)
		}
	}
	if strings.Contains(preview.Body, "aaaa-bbbb") || preview.Title != "Stored XSS in comments" || preview.Priority == "" ||
		preview.DueDate != "2026-04-01" || preview.Tracker.Name != "servicedesk" || preview.Filed != nil || len(preview.SHA256) != 64 ||
		preview.Payload["body"] != preview.Body || ft.calls.Load() != 0 {
		t.Errorf("preview = %+v, %d calls", preview, ft.calls.Load())
	}

	file := func(body map[string]any) *httptest.ResponseRecorder {
		return postJSON(t, h, base+"/ticket", body)
	}
	named := map[string]any{"tracker": "servicedesk", "by": "alice", "generated_at": preview.GeneratedAt, "sha256": preview.SHA256}
	for name, c := range map[string]struct {
		body map[string]any
		code int
	}{
		"no preview":       {map[string]any{"tracker": "servicedesk", "by": "alice"}, http.StatusBadRequest},
		"no name":          {map[string]any{"tracker": "servicedesk", "generated_at": preview.GeneratedAt, "sha256": preview.SHA256}, http.StatusBadRequest},
		"another preview":  {map[string]any{"tracker": "servicedesk", "by": "alice", "generated_at": preview.GeneratedAt, "sha256": strings.Repeat("0", 64)}, http.StatusConflict},
		"an older preview": {map[string]any{"tracker": "servicedesk", "by": "alice", "generated_at": preview.GeneratedAt.Add(-time.Hour), "sha256": preview.SHA256}, http.StatusConflict},
		"no such tracker":  {map[string]any{"tracker": "jira", "by": "alice", "generated_at": preview.GeneratedAt, "sha256": preview.SHA256}, http.StatusBadRequest},
	} {
		if rec := file(c.body); rec.Code != c.code {
			t.Errorf("%s: %d %s, want %d", name, rec.Code, rec.Body.String(), c.code)
		}
	}
	if ft.calls.Load() != 0 {
		t.Fatalf("a refused filing reached the tracker %d times", ft.calls.Load())
	}

	rec = file(named)
	if rec.Code != http.StatusCreated {
		t.Fatalf("file = %d: %s", rec.Code, rec.Body.String())
	}
	var filed struct {
		Ticket  pgdb.FindingTicket `json:"ticket"`
		Created bool               `json:"created"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &filed); err != nil || !filed.Created || filed.Ticket.ExternalID != "7" ||
		filed.Ticket.URL != "https://tickets.example.com/7" || filed.Ticket.CreatedBy != "alice" {
		t.Fatalf("filed = %+v, %v", filed, err)
	}
	var sent map[string]any
	if err := json.Unmarshal([]byte(ft.sent()), &sent); err != nil || !reflect.DeepEqual(sent, preview.Payload) {
		t.Errorf("sent %v, previewed %v (%v)", sent, preview.Payload, err)
	}
	select {
	case ev := <-created:
		p := ev.Payload
		if ev.EngagementID != f.eng.ID || p["finding_id"] != id || p["tracker"] != "servicedesk" || p["external_id"] != "7" || p["by"] != "alice" {
			t.Errorf("event = %+v", ev)
		}
	case <-time.After(5 * time.Second):
		t.Error("no ticket_created event")
	}

	if rec := file(map[string]any{"tracker": "servicedesk", "by": "bob"}); rec.Code != http.StatusOK || ft.calls.Load() != 1 ||
		!strings.Contains(rec.Body.String(), `"created":false`) || !strings.Contains(rec.Body.String(), `"created_by":"alice"`) {
		t.Errorf("filing again = %d %s, %d calls", rec.Code, rec.Body.String(), ft.calls.Load())
	}
	if again := decode[outgoing](t, postJSON(t, h, base+"/ticket/preview", map[string]any{"tracker": "servicedesk"})); again.Filed == nil ||
		again.Filed.ExternalID != "7" {
		t.Errorf("a filed finding's preview = %+v", again.Filed)
	}
	if got := wantItems(t, h, base+"/tickets", 1)[0]; got["tracker"] != "servicedesk" || got["external_id"] != "7" {
		t.Errorf("tickets = %+v", got)
	}
}

// A preview is refused once the finding reads differently.
func TestTicketFilingRefusesAChangedFinding(t *testing.T) {
	t.Setenv("TRACKER_TEST_TOKEN", fakeTrackerToken)
	ft := newFakeTracker(t)
	f, h, _, id := ticketFixture(t, ft.srv.URL)
	base := "/api/vulnerabilities/" + strconv.FormatInt(id, 10)
	preview := decode[outgoing](t, postJSON(t, h, base+"/ticket/preview", map[string]any{"tracker": "servicedesk"}))
	owner := "platform team"
	if _, err := f.deps.Engagements.ChangeFinding(context.Background(), id, pgdb.FindingChange{Owner: &owner, By: "bob"}); err != nil {
		t.Fatal(err)
	}
	rec := postJSON(t, h, base+"/ticket", map[string]any{"tracker": "servicedesk", "by": "alice",
		"generated_at": preview.GeneratedAt, "sha256": preview.SHA256})
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "preview it again") || ft.calls.Load() != 0 {
		t.Errorf("filing a changed finding = %d %s, %d calls", rec.Code, rec.Body.String(), ft.calls.Load())
	}
}

// A tracker that refuses, or redirects elsewhere, files nothing; its token
// is never in the answer.
func TestTicketFilingKeepsTheTokenAndTheHost(t *testing.T) {
	t.Setenv("TRACKER_TEST_TOKEN", fakeTrackerToken)
	ft := newFakeTracker(t)
	_, h, _, id := ticketFixture(t, ft.srv.URL)
	base := "/api/vulnerabilities/" + strconv.FormatInt(id, 10)
	fileNow := func() *httptest.ResponseRecorder {
		preview := decode[outgoing](t, postJSON(t, h, base+"/ticket/preview", map[string]any{"tracker": "servicedesk"}))
		return postJSON(t, h, base+"/ticket", map[string]any{"tracker": "servicedesk", "by": "alice",
			"generated_at": preview.GeneratedAt, "sha256": preview.SHA256})
	}

	ft.set(http.StatusForbidden, `{"message": "token `+fakeTrackerToken+` is not allowed"}`, "")
	if rec := fileNow(); rec.Code != http.StatusBadGateway || strings.Contains(rec.Body.String(), fakeTrackerToken) ||
		!strings.Contains(rec.Body.String(), "403") {
		t.Errorf("a refusal = %d %s", rec.Code, rec.Body.String())
	}

	var reached atomic.Bool
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Store(true) }))
	defer other.Close()
	ft.set(0, "", other.URL+"/issues")
	if rec := fileNow(); rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "307") || reached.Load() {
		t.Errorf("a redirect = %d %s, followed %v", rec.Code, rec.Body.String(), reached.Load())
	}
	wantItems(t, h, base+"/tickets", 0)
}

func TestTicketRoutesRefuse(t *testing.T) {
	ft := newFakeTracker(t)
	_, h, _, id := ticketFixture(t, ft.srv.URL)
	missing := "/api/vulnerabilities/" + strconv.FormatInt(id+100, 10)
	for name, c := range map[string]struct {
		path string
		body any
		code int
	}{
		"a bad id":          {"/api/vulnerabilities/x/ticket/preview", map[string]any{"tracker": "servicedesk"}, http.StatusBadRequest},
		"a bad body":        {"/api/vulnerabilities/1/ticket/preview", "not an object", http.StatusBadRequest},
		"no such tracker":   {"/api/vulnerabilities/1/ticket/preview", map[string]any{"tracker": "jira"}, http.StatusBadRequest},
		"no such finding":   {missing + "/ticket/preview", map[string]any{"tracker": "servicedesk"}, http.StatusNotFound},
		"filing no finding": {missing + "/ticket", map[string]any{"tracker": "servicedesk", "by": "a", "sha256": "x", "generated_at": time.Now()}, http.StatusNotFound},
	} {
		if rec := postJSON(t, h, c.path, c.body); rec.Code != c.code {
			t.Errorf("%s: %d %s, want %d", name, rec.Code, rec.Body.String(), c.code)
		}
	}
	if rec := get(h, missing+"/tickets"); rec.Code != http.StatusNotFound {
		t.Errorf("tickets of no finding = %d", rec.Code)
	}
	if rec := get(h, "/api/vulnerabilities/x/tickets"); rec.Code != http.StatusBadRequest {
		t.Errorf("tickets of a bad id = %d", rec.Code)
	}

	bare := New(Deps{}).Handler()
	if got := wantItems(t, bare, "/api/trackers", 0); got == nil {
		t.Error("no trackers listed as null")
	}
	if rec := postJSON(t, bare, "/api/vulnerabilities/1/ticket", map[string]any{"tracker": "servicedesk"}); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("no Postgres = %d", rec.Code)
	}
	if rec := get(bare, "/api/vulnerabilities/1/tickets"); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("no Postgres, tickets = %d", rec.Code)
	}
	if rec := postJSON(t, New(Deps{Engagements: &pgdb.Engagements{}}).Handler(), "/api/vulnerabilities/1/ticket/preview",
		map[string]any{"tracker": "x"}); rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "Postgres") {
		t.Errorf("no ticket store = %d", rec.Code)
	}
}
