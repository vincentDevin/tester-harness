package httpapi

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"tester-harness/internal/sandbox"
	"tester-harness/internal/terminal"
)

// fakeTerminal is an engagement's sandbox with two tmux sessions of its own
// and one of another engagement's.
// reads counts the panes it reads.
func fakeTerminal(engagementID int64, listErr error) (w *terminal.Watcher, reads *atomic.Int32) {
	reads = new(atomic.Int32)
	own := "engagement-" + strconv.FormatInt(engagementID, 10)
	run := func(_ context.Context, _ sandbox.Config, args ...string) ([]byte, error) {
		if args[0] == "list-sessions" {
			return []byte(own + "\t1\t0\t1700000000\n" + own + "-recon\t2\t1\t1700000100\nengagement-999999\t1\t0\t1700000000\n"), listErr
		}
		reads.Add(1)
		return []byte("$ whoami\nroot\n"), nil
	}
	locate := func(_ context.Context, id int64) (sandbox.Config, bool) {
		return sandbox.Config{Enabled: true}, id == engagementID
	}
	return terminal.New(locate, run, nil, 10*time.Millisecond), reads
}

func TestTerminalSessionsRoute(t *testing.T) {
	t.Parallel()
	f := newPGFixture(t)
	d := f.deps
	d.Terminal, _ = fakeTerminal(f.eng.ID, nil)
	h := New(d).Handler()

	got := mustOK[struct {
		EngagementID int64              `json:"engagement_id"`
		Sandbox      bool               `json:"sandbox"`
		Sessions     []terminal.Session `json:"sessions"`
	}](t, h, "/api/engagements/"+f.id+"/terminal")
	if got.EngagementID != f.eng.ID || !got.Sandbox || len(got.Sessions) != 2 ||
		got.Sessions[0].Name != "engagement-"+f.id || got.Sessions[1].Name != "engagement-"+f.id+"-recon" {
		t.Errorf("sessions = %+v", got)
	}

	// Another engagement with no sandbox running has no sessions.
	other, err := f.deps.Engagements.Start(context.Background(), f.eng)
	if err != nil {
		t.Fatal(err)
	}
	none := mustOK[map[string]any](t, h, "/api/engagements/"+strconv.FormatInt(other.ID, 10)+"/terminal")
	if none["sandbox"] != false || len(none["sessions"].([]any)) != 0 {
		t.Errorf("no sandbox = %v", none)
	}

	d.Terminal, _ = fakeTerminal(f.eng.ID, errors.New("exit status 125: docker daemon unreachable"))
	for path, c := range map[string]struct {
		h    http.Handler
		want int
	}{
		"/api/engagements/" + f.id + "/terminal": {New(d).Handler(), http.StatusBadGateway},
		"/api/engagements/x/terminal":            {h, http.StatusBadRequest},
		"/api/engagements/999999/terminal":       {h, http.StatusNotFound},
		"/api/engagements/1/terminal":            {New(Deps{}).Handler(), http.StatusServiceUnavailable},
	} {
		if rec := get(c.h, path); rec.Code != c.want {
			t.Errorf("GET %s = %d, want %d: %s", path, rec.Code, c.want, rec.Body.String())
		}
	}
}

// The stream sends the pane at once, and stops reading it when the viewer
// leaves.
func TestTerminalStreamRoute(t *testing.T) {
	t.Parallel()
	f := newPGFixture(t)
	d := f.deps
	var reads *atomic.Int32
	d.Terminal, reads = fakeTerminal(f.eng.ID, nil)
	srv := httptest.NewServer(New(d).Handler())
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/engagements/"+f.id+"/terminal/engagement-"+f.id+"/stream", nil)
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("stream = %d %s", res.StatusCode, res.Header.Get("Content-Type"))
	}
	line, err := bufio.NewReader(res.Body).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	var frame terminal.Frame
	if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &frame); err != nil ||
		frame.Text != "$ whoami\nroot" || frame.Session != "engagement-"+f.id {
		t.Errorf("first frame %q: %+v, %v", line, frame, err)
	}
	cancel()
	_ = res.Body.Close()
	// Once the viewer has gone, the reads stop.
	deadline := time.Now().Add(5 * time.Second)
	for {
		before := reads.Load()
		time.Sleep(50 * time.Millisecond)
		if reads.Load() == before {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the pane was still read after the viewer left")
		}
	}

	other, err := f.deps.Engagements.Start(context.Background(), f.eng)
	if err != nil {
		t.Fatal(err)
	}
	h := New(d).Handler()
	for path, want := range map[string]int{
		"/api/engagements/" + f.id + "/terminal/engagement-999999/stream":                                                             http.StatusBadRequest,
		"/api/engagements/" + strconv.FormatInt(other.ID, 10) + "/terminal/engagement-" + strconv.FormatInt(other.ID, 10) + "/stream": http.StatusConflict,
		"/api/engagements/999999/terminal/engagement-999999/stream":                                                                   http.StatusNotFound,
	} {
		if rec := get(h, path); rec.Code != want {
			t.Errorf("GET %s = %d, want %d: %s", path, rec.Code, want, rec.Body.String())
		}
	}
	rec := httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/engagements/"+f.id+"/terminal/engagement-"+f.id+"/stream", nil)
	New(d).terminalStream(struct{ http.ResponseWriter }{rec}, req)
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("a writer that cannot stream = %d", rec.Code)
	}
}
