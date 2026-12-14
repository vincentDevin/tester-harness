// Package terminal lets an operator watch an engagement's tmux sessions in
// its sandbox: the sessions it has, and each session's pane as it changes.
// Watching reads only: it never creates a sandbox, it reads a session's pane
// only while someone watches it, and one poller serves every viewer of a
// session.
package terminal

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"tester-harness/internal/sandbox"
)

// ErrNoSandbox is an engagement with no sandbox running to watch.
var ErrNoSandbox = errors.New("terminal: the engagement has no sandbox running")

// ErrSession is a session name that is not one of the engagement's own.
var ErrSession = errors.New("terminal: not one of the engagement's sessions")

// Locator finds an engagement's running sandbox. It never starts one.
type Locator func(ctx context.Context, engagementID int64) (sandbox.Config, bool)

// Runner runs tmux in a sandbox and returns its output.
type Runner func(ctx context.Context, cfg sandbox.Config, args ...string) ([]byte, error)

// Session is one of an engagement's tmux sessions.
type Session struct {
	Name     string    `json:"name"`
	Windows  int       `json:"windows"`
	Attached bool      `json:"attached"`
	Activity time.Time `json:"activity"`
}

// Frame is a session's pane as it stood at a moment. Text is the pane's
// visible lines and scrollback tail, with SGR colour codes kept and secrets
// masked; Error says why the pane could not be read.
type Frame struct {
	Session string    `json:"session"`
	Text    string    `json:"text"`
	Error   string    `json:"error,omitempty"`
	At      time.Time `json:"at"`
}

const (
	captureLines = 200
	maxPaneBytes = 64 << 10
	readTimeout  = 10 * time.Second
)

// Watcher serves the panes of engagements' tmux sessions.
type Watcher struct {
	locate Locator
	run    Runner
	mask   func(string) string
	every  time.Duration

	mu      sync.Mutex
	pollers map[string]*poller
}

// New returns a Watcher that finds sandboxes with locate, runs tmux with run,
// masks every pane with mask, and reads a watched pane every interval.
func New(locate Locator, run Runner, mask func(string) string, every time.Duration) *Watcher {
	if mask == nil {
		mask = func(s string) string { return s }
	}
	return &Watcher{locate: locate, run: run, mask: mask, every: every, pollers: map[string]*poller{}}
}

// Own reports whether session is one of the engagement's: engagement-<id> or
// a session under it.
func Own(engagementID int64, session string) bool {
	own := "engagement-" + strconv.FormatInt(engagementID, 10)
	return session == own || strings.HasPrefix(session, own+"-") && validName.MatchString(session)
}

var validName = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_-]{0,63}$`)

// Sessions lists the engagement's tmux sessions, by name.
func (w *Watcher) Sessions(ctx context.Context, engagementID int64) ([]Session, error) {
	cfg, ok := w.locate(ctx, engagementID)
	if !ok {
		return nil, ErrNoSandbox
	}
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	out, err := w.run(ctx, cfg, "list-sessions", "-F", "#{session_name}\t#{session_windows}\t#{session_attached}\t#{session_activity}")
	if err != nil {
		if noServer(out, err) {
			return []Session{}, nil
		}
		return nil, fmt.Errorf("terminal: list sessions: %w", err)
	}
	sessions := []Session{}
	for line := range strings.Lines(string(out)) {
		f := strings.Split(strings.TrimSpace(line), "\t")
		if len(f) != 4 || !Own(engagementID, f[0]) {
			continue
		}
		windows, _ := strconv.Atoi(f[1])
		activity, _ := strconv.ParseInt(f[3], 10, 64)
		sessions = append(sessions, Session{Name: f[0], Windows: windows, Attached: f[2] != "0", Activity: time.Unix(activity, 0).UTC()})
	}
	slices.SortFunc(sessions, func(a, b Session) int { return strings.Compare(a.Name, b.Name) })
	return sessions, nil
}

// noServer is tmux saying it has no sessions at all.
func noServer(out []byte, err error) bool {
	msg := strings.ToLower(string(out) + " " + err.Error())
	return strings.Contains(msg, "no server running") || strings.Contains(msg, "no sessions") || strings.Contains(msg, "no such file or directory")
}

// Watch subscribes to a session's pane: the frames arrive on the channel,
// the first at once and then each time the pane changes, until stop is
// called. Every viewer of a session shares one poller, which stops when the
// last viewer does.
func (w *Watcher) Watch(ctx context.Context, engagementID int64, session string) (frames <-chan Frame, stop func(), err error) {
	if !Own(engagementID, session) {
		return nil, nil, ErrSession
	}
	cfg, ok := w.locate(ctx, engagementID)
	if !ok {
		return nil, nil, ErrNoSandbox
	}
	key := strconv.FormatInt(engagementID, 10) + "/" + session
	ch := make(chan Frame, 1)
	w.mu.Lock()
	p := w.pollers[key]
	if p == nil {
		p = &poller{w: w, cfg: cfg, session: session, viewers: map[chan Frame]bool{}, done: make(chan struct{})}
		w.pollers[key] = p
		go p.run()
	}
	p.viewers[ch] = true
	if p.last != nil {
		ch <- *p.last
	}
	w.mu.Unlock()

	var once sync.Once
	return ch, func() {
		once.Do(func() {
			w.mu.Lock()
			defer w.mu.Unlock()
			delete(p.viewers, ch)
			if len(p.viewers) == 0 {
				delete(w.pollers, key)
				close(p.done)
			}
		})
	}, nil
}

// poller reads one session's pane while it has viewers.
type poller struct {
	w       *Watcher
	cfg     sandbox.Config
	session string
	viewers map[chan Frame]bool
	last    *Frame
	done    chan struct{}
}

func (p *poller) run() {
	tick := time.NewTicker(p.w.every)
	defer tick.Stop()
	for {
		p.read()
		select {
		case <-p.done:
			return
		case <-tick.C:
		}
	}
}

// read captures the pane and sends it to every viewer if it changed. A viewer
// that has not taken the last frame gets the newer one in its place.
func (p *poller) read() {
	ctx, cancel := context.WithTimeout(context.Background(), readTimeout)
	defer cancel()
	out, err := p.w.run(ctx, p.cfg, "capture-pane", "-p", "-e", "-t", p.session, "-S", "-"+strconv.Itoa(captureLines))
	f := Frame{Session: p.session, At: time.Now().UTC()}
	if err != nil {
		f.Error = "the session cannot be read: it may have ended"
	} else {
		f.Text = p.w.mask(tail(out))
	}
	p.w.mu.Lock()
	defer p.w.mu.Unlock()
	if p.last != nil && p.last.Text == f.Text && p.last.Error == f.Error {
		return
	}
	p.last = &f
	for ch := range p.viewers {
		select {
		case <-ch:
		default:
		}
		ch <- f
	}
}

// tail is a pane's last maxPaneBytes, cut at a line, without its trailing
// blank lines.
func tail(out []byte) string {
	out = bytes.TrimRight(out, "\n ")
	if len(out) > maxPaneBytes {
		out = out[len(out)-maxPaneBytes:]
		if i := bytes.IndexByte(out, '\n'); i >= 0 {
			out = out[i+1:]
		}
	}
	return string(out)
}
