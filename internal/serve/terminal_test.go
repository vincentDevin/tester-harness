package serve

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"tester-harness/internal/terminal"
)

// The shared sandbox serves every engagement's sessions; tmux with no
// sessions is an empty list, not an error.
func TestTerminalWatcherSharedSandbox(t *testing.T) {
	t.Parallel()
	base, state := fakeDocker(t)
	w := terminalWatcher(nil, base, nil)
	if got, err := w.Sessions(context.Background(), 7); err != nil || len(got) != 0 {
		t.Errorf("no tmux server = %v, %v", got, err)
	}
	fakeDockerSet(t, state, "tmux", "engagement-7\t1\t0\t1700000000\nengagement-8\t1\t0\t1700000000\n")
	if got, err := w.Sessions(context.Background(), 7); err != nil || len(got) != 1 || got[0].Name != "engagement-7" {
		t.Errorf("sessions = %v, %v", got, err)
	}
	if len(callsMatching(fakeDockerCalls(t, state), "exec --interactive=false shared-sandbox tmux list-sessions")) != 2 {
		t.Errorf("calls = %v", fakeDockerCalls(t, state))
	}

	base.Enabled = false
	if _, err := terminalWatcher(nil, base, nil).Sessions(context.Background(), 7); !errors.Is(err, terminal.ErrNoSandbox) {
		t.Errorf("sandbox disabled = %v", err)
	}
}

// With per-engagement sandboxes, an engagement's own running container is
// read; one not running is never started.
func TestTerminalWatcherEngagementSandbox(t *testing.T) {
	t.Parallel()
	s, state, _ := testSandboxes(t)
	w := terminalWatcher(s, s.base, nil)
	if _, err := w.Sessions(context.Background(), 7); !errors.Is(err, terminal.ErrNoSandbox) {
		t.Errorf("no manager = %v", err)
	}

	fakeDockerSet(t, state, "image", "img")
	fakeDockerSet(t, state, "tmux", "engagement-7\t1\t0\t1700000000\n")
	if _, err := w.Sessions(context.Background(), 7); !errors.Is(err, terminal.ErrNoSandbox) {
		t.Errorf("not running = %v", err)
	}
	if err := os.MkdirAll(filepath.Join(state, "running"), 0o700); err != nil {
		t.Fatal(err)
	}
	fakeDockerSet(t, state, filepath.Join("running", "th-eng-7"), "")
	if got, err := w.Sessions(context.Background(), 7); err != nil || len(got) != 1 {
		t.Errorf("running = %v, %v", got, err)
	}
	calls := fakeDockerCalls(t, state)
	if len(callsMatching(calls, "exec --interactive=false th-eng-7 tmux list-sessions")) != 1 ||
		len(callsMatching(calls, "run ")) != 0 || len(callsMatching(calls, "create ")) != 0 {
		t.Errorf("calls = %v", calls)
	}
}
