package httpapi

import (
	"encoding/json"
	"net/http"
	"time"

	"tester-harness/internal/events"
)

// activityStream is the live activity feed as Server-Sent Events. It replays the
// bus ring buffer on connect, then streams new events until the client
// disconnects, with a 15s comment ping to keep the connection alive.
func (a *API) activityStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}

	q := r.URL.Query()
	f := events.Filter{
		TargetID: q.Get("target_id"),
		Source:   q.Get("source"),
		Type:     q.Get("type"),
		ConnID:   q.Get("conn_id"),
	}
	if eid := qInt(r, "engagement_id", 0); eid > 0 {
		f.EngagementID = int64(eid)
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no") // disable reverse-proxy buffering
	w.WriteHeader(http.StatusOK)

	ch, cancel := a.d.Bus.Subscribe(f)
	defer cancel()

	for _, ev := range a.d.Bus.Recent(f) {
		writeSSE(w, ev)
	}
	flusher.Flush()

	ping := time.NewTicker(15 * time.Second)
	defer ping.Stop()
	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case ev, open := <-ch:
			if !open {
				return
			}
			writeSSE(w, ev)
			flusher.Flush()
		case <-ping.C:
			_, _ = w.Write([]byte(": ping\n\n"))
			flusher.Flush()
		}
	}
}

func writeSSE(w http.ResponseWriter, ev events.ActivityEvent) {
	b, err := json.Marshal(ev)
	if err != nil {
		return
	}
	_, _ = w.Write([]byte("data: "))
	_, _ = w.Write(b)
	_, _ = w.Write([]byte("\n\n"))
}
