// Package canary is an opt-in, in-harness HTTP sink for the benign callbacks
// the beacon/persistence tests make. It is off by default and started only when
// the operator asks for it; a request to /c/{marker} (or carrying ?m={marker})
// records that marker as having called back and answers 204. With it running, a
// beacon test's "proven" means a real callback for that marker was observed,
// rather than assumed. It is not a command-and-control channel: it holds no
// state for a caller, runs no payload, and only notes which markers were seen.
package canary

import (
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// Listener records which benign callback markers have been observed.
type Listener struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

// New returns an empty listener.
func New() *Listener {
	return &Listener{seen: map[string]time.Time{}}
}

// ServeHTTP accepts a GET or POST to /c/{marker} (or any path with ?m={marker}),
// records the marker and answers 204. Anything else is refused; it never
// reflects input or runs anything.
func (l *Listener) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	marker := markerFrom(r)
	if marker == "" {
		http.NotFound(w, r)
		return
	}
	l.record(marker)
	w.WriteHeader(http.StatusNoContent)
}

// markerFrom reads the marker from the /c/{marker} path or the ?m= query.
func markerFrom(r *http.Request) string {
	if rest, ok := strings.CutPrefix(r.URL.Path, "/c/"); ok {
		if m := strings.Trim(strings.TrimSpace(rest), "/"); m != "" {
			return m
		}
	}
	return strings.TrimSpace(r.URL.Query().Get("m"))
}

func (l *Listener) record(marker string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, seen := l.seen[marker]; !seen {
		l.seen[marker] = time.Now().UTC()
	}
}

// CalledBack reports whether a callback for marker has been observed.
func (l *Listener) CalledBack(marker string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, ok := l.seen[marker]
	return ok
}

// SeenAt returns when a marker first called back, and whether it did.
func (l *Listener) SeenAt(marker string) (time.Time, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	t, ok := l.seen[marker]
	return t, ok
}

// Observed returns every marker seen, sorted.
func (l *Listener) Observed() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]string, 0, len(l.seen))
	for m := range l.seen {
		out = append(out, m)
	}
	sort.Strings(out)
	return out
}
