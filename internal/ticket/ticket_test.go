package ticket

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"tester-harness/internal/egress"
)

// fakeToken stands in for a tracker token; it is not one.
const fakeToken = "aaaa-bbbb-aaaa-bbbb"

func TestNewRefusesUnusableTrackers(t *testing.T) {
	gov := egress.New(egress.Config{})
	for name, cfgs := range map[string][]Config{
		"no name":            {{Kind: KindWebhook, BaseURL: "https://tickets.example.com/hook"}},
		"no URL":             {{Name: "t", Kind: KindWebhook, BaseURL: "tickets.example.com"}},
		"an unknown kind":    {{Name: "t", Kind: "jira", BaseURL: "https://jira.example.com"}},
		"GitLab, no project": {{Name: "t", Kind: KindGitLab, BaseURL: "https://gitlab.example.com", TokenEnv: "X"}},
		"GitLab, no token":   {{Name: "t", Kind: KindGitLab, BaseURL: "https://gitlab.example.com", Project: "p"}},
		"the same name twice": {
			{Name: "t", Kind: KindWebhook, BaseURL: "https://a.example.com"},
			{Name: "t", Kind: KindWebhook, BaseURL: "https://b.example.com"},
		},
	} {
		if _, err := New(cfgs, gov); !errors.Is(err, ErrConfig) {
			t.Errorf("%s: err = %v, want ErrConfig", name, err)
		}
	}
	trackers, err := New([]Config{{Name: "hook", Kind: KindWebhook, BaseURL: "https://tickets.example.com/hook"}}, gov)
	if err != nil || trackers["hook"].Name() != "hook" || trackers["hook"].Kind() != KindWebhook ||
		trackers["hook"].Host() != "https://tickets.example.com" {
		t.Errorf("New = %v, %v", trackers, err)
	}
}

func tracker(t *testing.T, c Config) Tracker {
	t.Helper()
	trackers, err := New([]Config{c}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return trackers[c.Name]
}

func TestGitLabFilesAnIssue(t *testing.T) {
	t.Setenv("TRACKER_TEST_TOKEN", fakeToken)
	var got struct {
		path, token string
		body        map[string]any
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.path, got.token = r.URL.EscapedPath(), r.Header.Get("PRIVATE-TOKEN")
		_ = json.NewDecoder(r.Body).Decode(&got.body)
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"iid": 42, "web_url": "https://gitlab.example.com/security/remediation/-/issues/42"}`)
	}))
	defer srv.Close()
	due := time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC)
	gl := tracker(t, Config{Name: "gl", Kind: KindGitLab, BaseURL: srv.URL + "/", Project: "security/remediation",
		TokenEnv: "TRACKER_TEST_TOKEN", Labels: []string{"security"}})
	ref, err := gl.Create(context.Background(), Ticket{Title: "Stored XSS", Body: "# Stored XSS", Labels: []string{"security", "web"},
		Priority: "act", DueDate: &due})
	if err != nil || ref != (Ref{ID: "42", URL: "https://gitlab.example.com/security/remediation/-/issues/42"}) {
		t.Fatalf("Create = %+v, %v", ref, err)
	}
	if got.path != "/api/v4/projects/security%2Fremediation/issues" || got.token != fakeToken {
		t.Errorf("request = %s with token %q", got.path, got.token)
	}
	if got.body["title"] != "Stored XSS" || got.body["description"] != "# Stored XSS" ||
		got.body["labels"] != "security,web,priority::act" || got.body["due_date"] != "2026-04-01" {
		t.Errorf("issue = %+v", got.body)
	}
}

func TestWebhookFilesATicket(t *testing.T) {
	t.Setenv("TRACKER_TEST_TOKEN", fakeToken)
	var auth string
	var body map[string]any
	answer := `{"id": 7, "url": "https://tickets.example.com/7"}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		_ = json.NewDecoder(r.Body).Decode(&body)
		_, _ = io.WriteString(w, answer)
	}))
	defer srv.Close()
	hook := tracker(t, Config{Name: "hook", Kind: KindWebhook, BaseURL: srv.URL + "/hooks/harness", TokenEnv: "TRACKER_TEST_TOKEN"})
	ref, err := hook.Create(context.Background(), Ticket{Title: "Stored XSS", Body: "body", Labels: []string{"web"}, Priority: "act"})
	if err != nil || ref != (Ref{ID: "7", URL: "https://tickets.example.com/7"}) || auth != "Bearer "+fakeToken {
		t.Fatalf("Create = %+v, %v (auth %q)", ref, err, auth)
	}
	if body["title"] != "Stored XSS" || body["priority"] != "act" || body["due_date"] != nil {
		t.Errorf("ticket = %+v", body)
	}

	answer = `{"id": "INC-9"}`
	due := time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC)
	open := tracker(t, Config{Name: "open", Kind: KindWebhook, BaseURL: srv.URL})
	if ref, err := open.Create(context.Background(), Ticket{Title: "x", DueDate: &due}); err != nil || ref.ID != "INC-9" || auth != "" ||
		body["due_date"] != "2026-04-01" {
		t.Errorf("a webhook with no token: %+v, %v, auth %q, ticket %+v", ref, err, auth, body)
	}
}

// The token never appears in an error, even when the tracker echoes it.
func TestErrorsNeverCarryTheToken(t *testing.T) {
	t.Setenv("TRACKER_TEST_TOKEN", fakeToken)
	var answer string
	status := http.StatusForbidden
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, answer)
	}))
	defer srv.Close()
	gl := tracker(t, Config{Name: "gl", Kind: KindGitLab, BaseURL: srv.URL, Project: "1", TokenEnv: "TRACKER_TEST_TOKEN"})
	hook := tracker(t, Config{Name: "hook", Kind: KindWebhook, BaseURL: srv.URL, TokenEnv: "TRACKER_TEST_TOKEN"})
	for _, c := range []struct {
		name    string
		tr      Tracker
		status  int
		answer  string
		message string
	}{
		{"a refusal that echoes the token", gl, http.StatusForbidden, `{"message": "token ` + fakeToken + ` is not allowed"}`, "403 Forbidden"},
		{"an answer that is not JSON", gl, http.StatusCreated, "<html>" + fakeToken, "nothing it could read"},
		{"an issue with no number", gl, http.StatusCreated, `{"web_url": "x"}`, "no issue number"},
		{"a ticket with no id", hook, http.StatusOK, `{"url": "x"}`, "no id"},
		{"a null id", hook, http.StatusOK, `{"id": null}`, "no id"},
	} {
		status, answer = c.status, c.answer
		_, err := c.tr.Create(context.Background(), Ticket{Title: "x"})
		if !errors.Is(err, ErrTracker) || !strings.Contains(err.Error(), c.message) || strings.Contains(err.Error(), fakeToken) {
			t.Errorf("%s: err = %v", c.name, err)
		}
	}

	t.Setenv("TRACKER_TEST_TOKEN", "")
	for _, tr := range []Tracker{gl, hook} {
		if _, err := tr.Create(context.Background(), Ticket{Title: "x"}); !errors.Is(err, ErrTracker) ||
			!strings.Contains(err.Error(), "TRACKER_TEST_TOKEN is not set") {
			t.Errorf("%s with its token unset: err = %v", tr.Kind(), err)
		}
	}
}

// A tracker that redirects is not followed: the request stays on its host.
func TestRedirectsAreNotFollowed(t *testing.T) {
	var reached atomic.Bool
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Store(true) }))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/issues", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	hook := tracker(t, Config{Name: "hook", Kind: KindWebhook, BaseURL: srv.URL})
	if _, err := hook.Create(context.Background(), Ticket{Title: "x"}); !errors.Is(err, ErrTracker) || !strings.Contains(err.Error(), "307") {
		t.Errorf("err = %v, want the redirect refused", err)
	}
	if reached.Load() {
		t.Error("the redirect was followed to another host")
	}

	srv.Close()
	if _, err := hook.Create(context.Background(), Ticket{Title: "x"}); !errors.Is(err, ErrTracker) {
		t.Errorf("a tracker that is down: err = %v", err)
	}
}

func TestLabelsAndSnippets(t *testing.T) {
	if got := labels([]string{"security", " "}, []string{"web", "security"}); strings.Join(got, ",") != "security,web" {
		t.Errorf("labels = %q", got)
	}
	if s := snippet([]byte(strings.Repeat("a ", 150))); len(s) > 210 || !strings.HasSuffix(s, "…") {
		t.Errorf("snippet = %q", s)
	}
}
