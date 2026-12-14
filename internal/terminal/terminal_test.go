package terminal

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tester-harness/internal/sandbox"
)

// fakeTmux answers list-sessions and capture-pane as a sandbox's tmux would,
// and counts the panes it was asked for.
type fakeTmux struct {
	mu       sync.Mutex
	sessions string
	listErr  error
	pane     string
	paneErr  error
	captures atomic.Int32
}

func (f *fakeTmux) run(_ context.Context, _ sandbox.Config, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch args[0] {
	case "list-sessions":
		return []byte(f.sessions), f.listErr
	case "capture-pane":
		f.captures.Add(1)
		return []byte(f.pane), f.paneErr
	}
	return nil, errors.New("unexpected tmux " + args[0])
}

func (f *fakeTmux) set(pane string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pane, f.paneErr = pane, err
}

// running is a locator for an engagement whose sandbox is up; stopped is
// one for an engagement with none.
func running(context.Context, int64) (sandbox.Config, bool) {
	return sandbox.Config{Enabled: true}, true
}
func stopped(context.Context, int64) (sandbox.Config, bool) { return sandbox.Config{}, false }

func mask(s string) string { return strings.ReplaceAll(s, "hunter2", "[REDACTED]") }

func TestOwnSessions(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]bool{
		"engagement-7": true, "engagement-7-recon": true, "engagement-70": false, "engagement-7-": true,
		"engagement-7-a/b": false, "engagement-8": false, "agent-main": false, "": false,
	} {
		if Own(7, name) != want {
			t.Errorf("Own(7, %q) = %v", name, !want)
		}
	}
}

func TestSessions(t *testing.T) {
	t.Parallel()
	tmux := &fakeTmux{sessions: "engagement-7-recon\t2\t1\t1700000100\nengagement-70\t1\t0\t1700000000\n" +
		"engagement-7\t1\t0\t1700000000\nagent-main\t1\t0\t1700000000\nmalformed line\n"}
	w := New(running, tmux.run, nil, time.Hour)
	got, err := w.Sessions(context.Background(), 7)
	if err != nil || len(got) != 2 || got[0].Name != "engagement-7" || got[1].Name != "engagement-7-recon" ||
		got[1].Windows != 2 || !got[1].Attached || got[1].Activity != time.Unix(1700000100, 0).UTC() {
		t.Fatalf("sessions = %+v, %v", got, err)
	}

	tmux.listErr = errors.New("exit status 1: no server running on /tmp/tmux-0/default")
	if got, err := w.Sessions(context.Background(), 7); err != nil || got == nil || len(got) != 0 {
		t.Errorf("no tmux server = %v, %v", got, err)
	}
	tmux.listErr = errors.New("exit status 125: docker exec failed")
	if _, err := w.Sessions(context.Background(), 7); err == nil {
		t.Error("a failed list was not reported")
	}
	if _, err := New(stopped, tmux.run, nil, time.Hour).Sessions(context.Background(), 7); !errors.Is(err, ErrNoSandbox) {
		t.Errorf("no sandbox = %v", err)
	}
}

// watched is how many sessions are being read: one per session with a viewer.
func watched(w *Watcher) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.pollers)
}

func next(t *testing.T, ch <-chan Frame) Frame {
	t.Helper()
	select {
	case f := <-ch:
		return f
	case <-time.After(5 * time.Second):
		t.Fatal("no frame")
		return Frame{}
	}
}

// Every viewer of a session shares one poller, which sends a masked frame
// when the pane changes and stops when the last viewer leaves.
func TestWatchSharesOnePoller(t *testing.T) {
	t.Parallel()
	tmux := &fakeTmux{}
	tmux.set("$ export PASSWORD=hunter2\n\n\n", nil)
	w := New(running, tmux.run, mask, 10*time.Millisecond)

	a, stopA, err := w.Watch(context.Background(), 7, "engagement-7")
	if err != nil {
		t.Fatal(err)
	}
	if f := next(t, a); f.Text != "$ export PASSWORD=[REDACTED]" || f.Session != "engagement-7" || f.Error != "" {
		t.Errorf("first frame = %+v", f)
	}
	b, stopB, err := w.Watch(context.Background(), 7, "engagement-7")
	if err != nil {
		t.Fatal(err)
	}
	if f := next(t, b); f.Text != "$ export PASSWORD=[REDACTED]" {
		t.Errorf("a second viewer's first frame = %+v", f)
	}
	if n := watched(w); n != 1 {
		t.Errorf("%d pollers for one session", n)
	}

	// Unchanged, nothing is sent; changed, every viewer gets it.
	time.Sleep(50 * time.Millisecond)
	select {
	case f := <-a:
		t.Errorf("an unchanged pane was sent again: %+v", f)
	default:
	}
	tmux.set("$ id\nuid=0(root)", nil)
	if f := next(t, a); f.Text != "$ id\nuid=0(root)" {
		t.Errorf("viewer a = %+v", f)
	}
	if f := next(t, b); f.Text != "$ id\nuid=0(root)" {
		t.Errorf("viewer b = %+v", f)
	}
	tmux.set("", errors.New("can't find session"))
	if f := next(t, a); f.Error == "" || f.Text != "" {
		t.Errorf("an ended session = %+v", f)
	}

	stopA()
	stopA()
	if watched(w) != 1 {
		t.Error("the poller stopped while a viewer remained")
	}
	stopB()
	if watched(w) != 0 {
		t.Error("the poller outlived its last viewer")
	}
	time.Sleep(30 * time.Millisecond)
	after := tmux.captures.Load()
	time.Sleep(60 * time.Millisecond)
	if tmux.captures.Load() != after {
		t.Error("the pane was still read with nobody watching")
	}
}

func TestWatchRefusals(t *testing.T) {
	t.Parallel()
	tmux := &fakeTmux{}
	w := New(running, tmux.run, nil, time.Hour)
	for _, s := range []string{"engagement-8", "agent-main", "engagement-70"} {
		if _, _, err := w.Watch(context.Background(), 7, s); !errors.Is(err, ErrSession) {
			t.Errorf("%s = %v", s, err)
		}
	}
	if _, _, err := New(stopped, tmux.run, nil, time.Hour).Watch(context.Background(), 7, "engagement-7"); !errors.Is(err, ErrNoSandbox) {
		t.Errorf("no sandbox = %v", err)
	}
	if tmux.captures.Load() != 0 {
		t.Error("a refused watch read a pane")
	}
}

func TestTail(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("line of output\n", maxPaneBytes/10)
	got := tail([]byte(long + "\n\n"))
	if len(got) > maxPaneBytes || !strings.HasPrefix(got, "line of output") || strings.HasSuffix(got, "\n") {
		t.Errorf("tail is %d bytes, starts %q", len(got), got[:20])
	}
}
