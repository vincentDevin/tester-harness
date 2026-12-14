package scheduler

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/robfig/cron/v3"
	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/discovery"
	"tester-harness/internal/events"
	"tester-harness/internal/mcp"
	"tester-harness/internal/toolapi"
)

// recBus records published events.
type recBus struct {
	mu  sync.Mutex
	evs []events.ActivityEvent
}

func (b *recBus) Publish(ev events.ActivityEvent) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.evs = append(b.evs, ev)
}

func (b *recBus) Subscribe(events.Filter) (<-chan events.ActivityEvent, func()) {
	return make(chan events.ActivityEvent), func() {}
}

func (b *recBus) Recent(events.Filter) []events.ActivityEvent { return b.events() }

func (b *recBus) events() []events.ActivityEvent {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]events.ActivityEvent(nil), b.evs...)
}

func textResult(text string, isErr bool) *toolapi.ToolResult {
	r := &toolapi.ToolResult{IsError: isErr}
	if text != "" {
		r.Content = []toolapi.Content{{Type: "text", Text: text}}
	}
	return r
}

type playbookOutput struct {
	StepsTotal int                  `json:"steps_total"`
	StepsOK    int                  `json:"steps_ok"`
	StepsError int                  `json:"steps_error"`
	Stopped    bool                 `json:"stopped"`
	Results    []playbookStepResult `json:"results"`
}

func TestDispatchRoutesByKind(t *testing.T) {
	s := New(nil, nil, nil, nil, nil, nil, nil)
	s.engagements = fakeEngagements{eng: pgdb.Engagement{ID: 1, Status: "in_progress"}}
	engID := int64(1)
	cases := []struct {
		kind, want string
	}{
		{pgdb.JobKindPlaybook, "mcp server not configured"},
		{pgdb.JobKindDiscovery, "discovery sweeper not configured"},
		{pgdb.JobKindTrigger, "trigger job requires a url"},
		{"bogus", `unknown job kind "bogus"`},
	}
	for _, tc := range cases {
		t.Run(tc.kind, func(t *testing.T) {
			status, summary, out := s.dispatch(context.Background(), pgdb.ScheduledJob{Kind: tc.kind, EngagementID: &engID}, 0)
			if status != pgdb.JobRunError || !strings.Contains(summary, tc.want) {
				t.Fatalf("dispatch(%q) = %q %q, want error containing %q", tc.kind, status, summary, tc.want)
			}
			if out != nil {
				t.Errorf("output = %s, want nil", out)
			}
		})
	}
}

func TestRunPlaybookOutcomes(t *testing.T) {
	srv := mcp.NewServer(zap.NewNop())
	srv.RegisterTool(toolapi.Tool{Name: "ok"}, func(context.Context, map[string]any) (*toolapi.ToolResult, error) {
		return textResult("fine", false), nil
	})
	srv.RegisterTool(toolapi.Tool{Name: "fail"}, func(context.Context, map[string]any) (*toolapi.ToolResult, error) {
		return textResult("boom\ndetails", true), nil
	})
	srv.RegisterTool(toolapi.Tool{Name: "silent"}, func(context.Context, map[string]any) (*toolapi.ToolResult, error) {
		return textResult("", true), nil
	})
	srv.RegisterTool(toolapi.Tool{Name: "err"}, func(context.Context, map[string]any) (*toolapi.ToolResult, error) {
		return nil, errors.New("handler exploded")
	})
	srv.RegisterTool(toolapi.Tool{Name: "long"}, func(context.Context, map[string]any) (*toolapi.ToolResult, error) {
		return textResult(strings.Repeat("a", 700), false), nil
	})
	s := New(nil, nil, srv, nil, nil, nil, nil)

	cases := []struct {
		name        string
		spec        string
		wantStatus  string
		wantSummary string
		wantStopped bool
		wantErrors  []string // per-step Error ("" = none); nil skips the check
		wantSkipped []bool
	}{
		{name: "invalid spec", spec: `{"steps":"x"}`, wantStatus: pgdb.JobRunError, wantSummary: "invalid playbook spec"},
		{name: "empty spec", spec: ``, wantStatus: pgdb.JobRunError, wantSummary: "playbook has no steps"},
		{name: "null spec", spec: `null`, wantStatus: pgdb.JobRunError, wantSummary: "playbook has no steps"},
		{name: "all ok", spec: `{"steps":[{"tool":"ok"},{"tool":"ok"}]}`,
			wantStatus: pgdb.JobRunOK, wantSummary: "playbook: 2/2 steps ok, 0 failed",
			wantErrors: []string{"", ""}, wantSkipped: []bool{false, false}},
		{name: "error result stops", spec: `{"steps":[{"tool":"fail"},{"tool":"ok"}]}`,
			wantStatus: pgdb.JobRunError, wantSummary: "playbook: 0/2 steps ok, 1 failed", wantStopped: true,
			wantErrors: []string{"boom", ""}, wantSkipped: []bool{false, true}},
		{name: "continue on error", spec: `{"steps":[{"tool":"fail"},{"tool":"ok"}],"continue_on_error":true}`,
			wantStatus: pgdb.JobRunPartial, wantSummary: "playbook: 1/2 steps ok, 1 failed",
			wantErrors: []string{"boom", ""}, wantSkipped: []bool{false, false}},
		{name: "empty tool stops", spec: `{"steps":[{"tool":" "},{"tool":"ok"}]}`,
			wantStatus: pgdb.JobRunError, wantSummary: "0/2 steps ok, 1 failed", wantStopped: true,
			wantErrors: []string{"empty tool name", ""}, wantSkipped: []bool{false, true}},
		{name: "empty tool continues", spec: `{"steps":[{"tool":""},{"tool":"ok"}],"continue_on_error":true}`,
			wantStatus: pgdb.JobRunPartial, wantSummary: "1/2 steps ok, 1 failed",
			wantErrors: []string{"empty tool name", ""}, wantSkipped: []bool{false, false}},
		{name: "handler error", spec: `{"steps":[{"tool":"err"}]}`,
			wantStatus: pgdb.JobRunError, wantSummary: "0/1 steps ok, 1 failed", wantStopped: true,
			wantErrors: []string{"handler exploded"}, wantSkipped: []bool{false}},
		{name: "unknown tool", spec: `{"steps":[{"tool":"missing"}]}`,
			wantStatus: pgdb.JobRunError, wantSummary: "0/1 steps ok, 1 failed", wantStopped: true,
			wantErrors: []string{"tool missing not found"}, wantSkipped: []bool{false}},
		{name: "textless error result stops", spec: `{"steps":[{"tool":"silent"},{"tool":"ok"}]}`,
			wantStatus: pgdb.JobRunError, wantSummary: "0/2 steps ok, 1 failed", wantStopped: true,
			wantErrors: []string{"tool returned an error result", ""}, wantSkipped: []bool{false, true}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			job := pgdb.ScheduledJob{Kind: pgdb.JobKindPlaybook, Spec: json.RawMessage(tc.spec)}
			status, summary, out := s.runPlaybook(context.Background(), job)
			if status != tc.wantStatus || !strings.Contains(summary, tc.wantSummary) {
				t.Fatalf("got %q %q, want %q containing %q", status, summary, tc.wantStatus, tc.wantSummary)
			}
			if tc.wantErrors == nil {
				if out != nil {
					t.Errorf("output = %s, want nil", out)
				}
				return
			}
			var po playbookOutput
			if err := json.Unmarshal(out, &po); err != nil {
				t.Fatalf("decode output: %v", err)
			}
			if po.Stopped != tc.wantStopped || po.StepsTotal != len(tc.wantErrors) || len(po.Results) != len(tc.wantErrors) {
				t.Fatalf("output = %+v", po)
			}
			for i, r := range po.Results {
				if !strings.Contains(r.Error, tc.wantErrors[i]) || (tc.wantErrors[i] == "" && r.Error != "") {
					t.Errorf("step %d error = %q, want %q", i, r.Error, tc.wantErrors[i])
				}
				if r.Skipped != tc.wantSkipped[i] {
					t.Errorf("step %d skipped = %v, want %v", i, r.Skipped, tc.wantSkipped[i])
				}
				if r.OK != (r.Error == "" && !r.Skipped) {
					t.Errorf("step %d ok = %v with error %q skipped %v", i, r.OK, r.Error, r.Skipped)
				}
			}
		})
	}

	t.Run("long output is excerpted", func(t *testing.T) {
		job := pgdb.ScheduledJob{Spec: json.RawMessage(`{"steps":[{"tool":"long"}]}`)}
		_, _, out := s.runPlaybook(context.Background(), job)
		var po playbookOutput
		if err := json.Unmarshal(out, &po); err != nil {
			t.Fatal(err)
		}
		if got := po.Results[0].Output; got != strings.Repeat("a", 600)+"…" {
			t.Errorf("output excerpt len %d, want 600 + ellipsis", len(got))
		}
	})
}

func TestRunTrigger(t *testing.T) {
	type captured struct {
		method, contentType, token string
		body                       map[string]any
	}
	var (
		mu  sync.Mutex
		got captured
	)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		c := captured{method: r.Method, contentType: r.Header.Get("Content-Type"), token: r.Header.Get("X-Token")}
		_ = json.Unmarshal(raw, &c.body)
		mu.Lock()
		got = c
		mu.Unlock()
		switch r.URL.Path {
		case "/fail":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, "nope")
		case "/big":
			_, _ = io.WriteString(w, strings.Repeat("b", 5000))
		default:
			_, _ = io.WriteString(w, "accepted")
		}
	}))
	t.Cleanup(ts.Close)

	engID := int64(42)
	s := New(nil, nil, nil, nil, nil, nil, nil)

	cases := []struct {
		name        string
		spec        string
		wantStatus  string
		wantSummary string
		wantCode    int
		wantBody    string
	}{
		{"invalid spec", `{"url":1}`, pgdb.JobRunError, "invalid trigger spec", 0, ""},
		{"missing url", `{}`, pgdb.JobRunError, "trigger job requires a url", 0, ""},
		{"blank url", `{"url":"  "}`, pgdb.JobRunError, "trigger job requires a url", 0, ""},
		{"malformed url", `{"url":"http://[::1"}`, pgdb.JobRunError, "build trigger request", 0, ""},
		{"2xx", `{"url":"` + ts.URL + `/hook","headers":{"X-Token":"t0k"}}`, pgdb.JobRunOK, "returned HTTP 200", 200, "accepted"},
		{"non-2xx", `{"url":"` + ts.URL + `/fail"}`, pgdb.JobRunError, "returned HTTP 500", 500, "nope"},
		{"large body excerpted", `{"url":"` + ts.URL + `/big"}`, pgdb.JobRunOK, "returned HTTP 200", 200, strings.Repeat("b", 1000) + "…"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			job := pgdb.ScheduledJob{ID: 9, Name: "nightly", EngagementID: &engID, Kind: pgdb.JobKindTrigger, Spec: json.RawMessage(tc.spec)}
			status, summary, out := s.runTrigger(context.Background(), job)
			if status != tc.wantStatus || !strings.Contains(summary, tc.wantSummary) {
				t.Fatalf("got %q %q, want %q containing %q", status, summary, tc.wantStatus, tc.wantSummary)
			}
			if tc.wantCode == 0 {
				if out != nil {
					t.Errorf("output = %s, want nil", out)
				}
				return
			}
			var o struct {
				URL          string `json:"url"`
				StatusCode   int    `json:"status_code"`
				ResponseBody string `json:"response_body"`
			}
			if err := json.Unmarshal(out, &o); err != nil {
				t.Fatal(err)
			}
			if o.StatusCode != tc.wantCode || o.ResponseBody != tc.wantBody || !strings.HasPrefix(o.URL, ts.URL) {
				t.Errorf("output = %+v", o)
			}
		})
	}

	t.Run("request envelope", func(t *testing.T) {
		job := pgdb.ScheduledJob{ID: 9, Name: "nightly", EngagementID: &engID,
			Spec: json.RawMessage(`{"url":"` + ts.URL + `/hook","headers":{"X-Token":"t0k"}}`)}
		if status, summary, _ := s.runTrigger(context.Background(), job); status != pgdb.JobRunOK {
			t.Fatalf("status %q: %s", status, summary)
		}
		mu.Lock()
		c := got
		mu.Unlock()
		if c.method != http.MethodPost || c.contentType != "application/json" || c.token != "t0k" {
			t.Errorf("request = %+v", c)
		}
		if c.body["job_id"] != float64(9) || c.body["job_name"] != "nightly" || c.body["engagement_id"] != float64(42) {
			t.Errorf("envelope = %v", c.body)
		}
		if _, err := time.Parse(time.RFC3339, c.body["fired_at"].(string)); err != nil {
			t.Errorf("fired_at: %v", err)
		}
	})

	// Trigger URLs go out through the egress governor, pinned to the URL.
	t.Run("refused or failed destinations", func(t *testing.T) {
		s := New(nil, nil, nil, nil, nil, nil, nil)
		for url, want := range map[string]string{
			"http://127.0.0.1:1/hook":       "trigger POST failed",
			"http://169.254.169.254/latest": "link-local or cloud metadata",
			"ftp://files.example.com/x":     "trigger URL refused",
		} {
			job := pgdb.ScheduledJob{Spec: json.RawMessage(`{"url":"` + url + `"}`)}
			status, summary, out := s.runTrigger(context.Background(), job)
			if status != pgdb.JobRunError || !strings.Contains(summary, want) || out != nil {
				t.Errorf("%s: got %q %q %s", url, status, summary, out)
			}
		}
		if c1, _ := s.triggerClient("http://127.0.0.1:1/hook"); c1 == nil {
			t.Fatal("no client for a valid trigger URL")
		} else if c2, _ := s.triggerClient("http://127.0.0.1:1/hook"); c2 != c1 {
			t.Error("a trigger URL's client must be reused")
		}
	})
}

func TestRunDiscoveryPreconditions(t *testing.T) {
	engID := int64(3)
	srv := mcp.NewServer(zap.NewNop())
	cases := []struct {
		name    string
		sweeper *discovery.Sweeper
		engID   *int64
		spec    string
		want    string
		wantOut bool
	}{
		{"no sweeper", nil, &engID, ``, "discovery sweeper not configured", false},
		{"no engagement", discovery.New(srv, nil, nil, nil, nil), nil, ``, "requires an engagement_id", false},
		{"invalid spec", discovery.New(srv, nil, nil, nil, nil), &engID, `[`, "invalid discovery spec", false},
		{"default profile sweep error", discovery.New(nil, nil, nil, nil, nil), &engID, `{}`,
			`discovery "quick" failed: discovery: mcp server not configured`, true},
		{"named profile sweep error", discovery.New(srv, nil, nil, nil, nil), &engID, `{"profile":"bogus"}`,
			`discovery "bogus" failed: discovery: unknown profile`, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := New(nil, nil, nil, tc.sweeper, nil, nil, nil)
			job := pgdb.ScheduledJob{Kind: pgdb.JobKindDiscovery, EngagementID: tc.engID, Spec: json.RawMessage(tc.spec)}
			status, summary, out := s.runDiscovery(context.Background(), job)
			if status != pgdb.JobRunError || !strings.Contains(summary, tc.want) {
				t.Fatalf("got %q %q, want error containing %q", status, summary, tc.want)
			}
			if (out != nil) != tc.wantOut {
				t.Errorf("output = %s, want present=%v", out, tc.wantOut)
			}
		})
	}
}

func TestPublish(t *testing.T) {
	New(nil, nil, nil, nil, nil, nil, nil).publish(pgdb.ScheduledJob{}, pgdb.JobRunOK, "", 0)

	engID := int64(5)
	cases := []struct {
		name       string
		engID      *int64
		runStatus  string
		wantStatus string
		wantEng    int64
	}{
		{"ok with engagement", &engID, pgdb.JobRunOK, events.StatusCompleted, 5},
		{"partial", nil, pgdb.JobRunPartial, events.StatusCompleted, 0},
		{"error", nil, pgdb.JobRunError, events.StatusFailed, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bus := &recBus{}
			s := New(nil, nil, nil, nil, bus, nil, nil)
			job := pgdb.ScheduledJob{ID: 11, Name: "j", Kind: pgdb.JobKindTrigger, EngagementID: tc.engID}
			s.publish(job, tc.runStatus, "sum", 1500*time.Millisecond)
			evs := bus.events()
			if len(evs) != 1 {
				t.Fatalf("published %d events, want 1", len(evs))
			}
			ev := evs[0]
			if ev.Type != events.TypeScheduledJobRun || ev.Source != events.SourceSystem || ev.ToolName != "scheduler" {
				t.Errorf("event header = %+v", ev)
			}
			if ev.Status != tc.wantStatus || ev.EngagementID != tc.wantEng || ev.DurationMS != 1500 {
				t.Errorf("event = status %q eng %d dur %d", ev.Status, ev.EngagementID, ev.DurationMS)
			}
			p := ev.Payload
			if p["job_id"] != int64(11) || p["job_name"] != "j" || p["kind"] != pgdb.JobKindTrigger ||
				p["run_status"] != tc.runStatus || p["summary"] != "sum" {
				t.Errorf("payload = %v", p)
			}
		})
	}
}

func TestLifecycleWithoutStores(t *testing.T) {
	s := New(nil, nil, nil, nil, nil, nil, nil)
	if err := s.Start(context.Background()); err == nil || !strings.Contains(err.Error(), "stores not configured") {
		t.Errorf("Start err = %v", err)
	}
	if _, err := s.RunNow(context.Background(), 1); err == nil || !strings.Contains(err.Error(), "stores not configured") {
		t.Errorf("RunNow err = %v", err)
	}
	if err := s.Add(pgdb.ScheduledJob{ID: 1, Cron: "@hourly"}); err == nil || !strings.Contains(err.Error(), "not started") {
		t.Errorf("Add err = %v", err)
	}
	s.Remove(1)
	if s.nextRun(1) != nil {
		t.Error("nextRun before start must be nil")
	}
	s.Stop()
}

func TestRegisterAndNextRun(t *testing.T) {
	s := New(nil, nil, nil, nil, nil, nil, nil)
	s.cron = cron.New()

	if err := s.registerLocked(pgdb.ScheduledJob{ID: 1, Name: "bad", Cron: "not a cron"}); err == nil ||
		!strings.Contains(err.Error(), `cron "not a cron"`) {
		t.Fatalf("invalid cron err = %v", err)
	}
	if _, ok := s.entries[1]; ok {
		t.Fatal("invalid cron must not register")
	}
	if err := s.registerLocked(pgdb.ScheduledJob{ID: 2, Cron: "@hourly"}); err != nil {
		t.Fatal(err)
	}
	if s.nextRun(2) != nil {
		t.Error("an unstarted cron has no next time")
	}
	if s.nextRun(99) != nil {
		t.Error("an unknown job has no next time")
	}

	before := time.Now()
	s.cron.Start()
	t.Cleanup(s.Stop)
	next := s.nextRun(2)
	if next == nil || !next.After(before) || next.After(before.Add(time.Hour+time.Minute)) {
		t.Errorf("next = %v, want within the coming hour", next)
	}
}

func TestFireWithoutRunStore(t *testing.T) {
	bus := &recBus{}
	s := New(nil, nil, nil, nil, bus, nil, nil)
	s.fire(pgdb.ScheduledJob{ID: 1, Kind: pgdb.JobKindTrigger})
	s.Stop()
	if n := len(bus.events()); n != 0 {
		t.Errorf("a run that could not be opened published %d events", n)
	}
}

func TestHelpers(t *testing.T) {
	var v struct {
		A int `json:"a"`
	}
	for _, raw := range []string{"", "null"} {
		if err := unmarshalSpec(json.RawMessage(raw), &v); err != nil || v.A != 0 {
			t.Errorf("unmarshalSpec(%q) = %v, %+v", raw, err, v)
		}
	}
	if err := unmarshalSpec(json.RawMessage(`{"a":3}`), &v); err != nil || v.A != 3 {
		t.Errorf("unmarshalSpec = %v, %+v", err, v)
	}
	if err := unmarshalSpec(json.RawMessage(`{`), &v); err == nil {
		t.Error("unmarshalSpec accepted malformed JSON")
	}

	if out := marshalOutput(func() {}); out != nil {
		t.Errorf("marshalOutput(func) = %s, want nil", out)
	}
	if out := marshalOutput(map[string]int{"n": 1}); string(out) != `{"n":1}` {
		t.Errorf("marshalOutput = %s", out)
	}

	if got := resultText(nil); got != "" {
		t.Errorf("resultText(nil) = %q", got)
	}
	r := &toolapi.ToolResult{Content: []toolapi.Content{{Text: "a"}, {Text: "b"}}}
	if got := resultText(r); got != "ab" {
		t.Errorf("resultText = %q", got)
	}

	for _, tc := range []struct {
		in   string
		n    int
		want string
	}{
		{"  short  ", 10, "short"},
		{"abcdef", 3, "abc…"},
		{"abc", 3, "abc"},
	} {
		if got := excerpt(tc.in, tc.n); got != tc.want {
			t.Errorf("excerpt(%q, %d) = %q, want %q", tc.in, tc.n, got, tc.want)
		}
	}

	for _, tc := range []struct{ in, want string }{
		{"", ""},
		{"  one  ", "one"},
		{"\nfirst\nsecond\n", "first"},
	} {
		if got := firstLine(tc.in); got != tc.want {
			t.Errorf("firstLine(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestDispatchSkipsJobsOutsideAnActiveEngagement(t *testing.T) {
	active, done := int64(1), int64(2)
	heldAt := time.Now()
	cases := []struct {
		name   string
		eng    *int64
		lookup engagementLookup
		want   string
	}{
		{"no engagement", nil, fakeEngagements{}, "not bound to an engagement"},
		{"no store", &active, nil, "engagements store not configured"},
		{"unknown engagement", &active, fakeEngagements{eng: pgdb.Engagement{ID: 9}}, "could not be loaded"},
		{"finished engagement", &done, fakeEngagements{eng: pgdb.Engagement{ID: 2, Status: "complete"}}, "engagement 2 is complete"},
		{"held engagement", &done, fakeEngagements{eng: pgdb.Engagement{ID: 2, Status: "in_progress", HeldAt: &heldAt}}, "engagement 2 is on hold"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := New(nil, nil, nil, nil, nil, nil, nil)
			s.engagements = tc.lookup
			status, summary, _ := s.dispatch(context.Background(), pgdb.ScheduledJob{Kind: pgdb.JobKindPlaybook, EngagementID: tc.eng}, 0)
			if status != pgdb.JobRunError || !strings.HasPrefix(summary, "skipped: ") || !strings.Contains(summary, tc.want) {
				t.Fatalf("dispatch = %q %q, want a skip containing %q", status, summary, tc.want)
			}
		})
	}
}

func TestStopWaitsForRunsAndRefusesNewOnes(t *testing.T) {
	s := New(nil, nil, nil, nil, nil, nil, nil)
	if _, ok := s.begin(); !ok {
		t.Fatal("a run was refused before Stop")
	}
	stopped := make(chan struct{})
	go func() { s.Stop(); close(stopped) }()
	select {
	case <-stopped:
		t.Fatal("Stop returned while a run was still going")
	case <-time.After(50 * time.Millisecond):
	}
	s.wg.Done()
	<-stopped

	if _, ok := s.begin(); ok {
		t.Error("a run started after Stop")
	}
	bus := &recBus{}
	s.bus = bus
	s.fire(pgdb.ScheduledJob{ID: 1, Kind: pgdb.JobKindTrigger})
	if n := len(bus.events()); n != 0 {
		t.Errorf("a job fired after Stop published %d events", n)
	}
}

func TestRunNowAfterStop(t *testing.T) {
	s := New(new(pgdb.ScheduledJobs), new(pgdb.JobRuns), nil, nil, nil, nil, nil)
	s.Stop()
	if _, err := s.RunNow(context.Background(), 1); err == nil || !strings.Contains(err.Error(), "stopped") {
		t.Errorf("RunNow after Stop = %v, want a refusal", err)
	}
}

func TestExcerptKeepsCharactersWhole(t *testing.T) {
	if got := excerpt("aé", 2); got != "a…" {
		t.Errorf("excerpt = %q, want the multi-byte character left out whole", got)
	}
	if got := excerpt("abc", 2); got != "ab…" {
		t.Errorf("excerpt = %q", got)
	}
}
