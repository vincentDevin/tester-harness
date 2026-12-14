package events

import (
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/google/uuid"
)

// Why the persistence path dropped events.
const (
	GapQueueFull    = "queue_full"
	GapInsertFailed = "insert_failed"
)

// gap is what was dropped for one reason since the last audit_gap event.
type gap struct {
	dropped     int64
	first, last time.Time
}

// gaps counts drops until the drain can write them as audit_gap events.
type gaps struct {
	mu sync.Mutex
	by map[string]*gap
}

func (g *gaps) note(reason string, n int64, first, last time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.by == nil {
		g.by = map[string]*gap{}
	}
	x := g.by[reason]
	if x == nil {
		x = &gap{first: first, last: last}
		g.by[reason] = x
	}
	x.dropped += n
	if first.Before(x.first) {
		x.first = first
	}
	if last.After(x.last) {
		x.last = last
	}
}

// take returns an audit_gap event per reason with drops, and forgets them.
func (g *gaps) take() []ActivityEvent {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.by) == 0 {
		return nil
	}
	out := make([]ActivityEvent, 0, len(g.by))
	for _, reason := range slices.Sorted(maps.Keys(g.by)) {
		x := g.by[reason]
		out = append(out, ActivityEvent{
			ID: uuid.NewString(), Type: TypeAuditGap, Source: SourceSystem, Status: StatusCompleted, CreatedAt: time.Now(),
			Title: fmt.Sprintf("%d activity events were not recorded (%s)", x.dropped, reason),
			Payload: map[string]any{"dropped": x.dropped, "reason": reason,
				"first_at": x.first.UTC().Format(time.RFC3339Nano), "last_at": x.last.UTC().Format(time.RFC3339Nano)},
		})
	}
	clear(g.by)
	return out
}

// restore counts again the drops of an audit_gap event that was not written.
func (g *gaps) restore(ev ActivityEvent) {
	n, _ := ev.Payload["dropped"].(int64)
	reason, _ := ev.Payload["reason"].(string)
	first, _ := time.Parse(time.RFC3339Nano, fmt.Sprint(ev.Payload["first_at"]))
	last, _ := time.Parse(time.RFC3339Nano, fmt.Sprint(ev.Payload["last_at"]))
	g.note(reason, n, first, last)
}
