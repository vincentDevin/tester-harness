package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"tester-harness/internal/terminal"
)

// terminalSessions lists an engagement's tmux sessions. An engagement with no
// sandbox running has none, and sandbox is false.
func (a *API) terminalSessions(w http.ResponseWriter, r *http.Request) {
	id, ok := a.terminalEngagement(w, r)
	if !ok {
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	sessions, err := a.d.Terminal.Sessions(ctx, id)
	switch {
	case errors.Is(err, terminal.ErrNoSandbox):
		writeJSON(w, http.StatusOK, map[string]any{"engagement_id": id, "sandbox": false, "sessions": []terminal.Session{}})
	case err != nil:
		writeErr(w, http.StatusBadGateway, err.Error())
	default:
		writeJSON(w, http.StatusOK, map[string]any{"engagement_id": id, "sandbox": true, "sessions": sessions})
	}
}

// terminalStream streams a session's pane as Server-Sent Events: a frame at
// once, then one each time the pane changes, with a comment ping every 15s.
// It reads the pane only; nothing is sent to the session.
func (a *API) terminalStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	id, ok := a.terminalEngagement(w, r)
	if !ok {
		return
	}
	frames, stop, err := a.d.Terminal.Watch(r.Context(), id, r.PathValue("session"))
	switch {
	case errors.Is(err, terminal.ErrSession):
		writeErr(w, http.StatusBadRequest, "not one of the engagement's sessions")
		return
	case errors.Is(err, terminal.ErrNoSandbox):
		writeErr(w, http.StatusConflict, "the engagement has no sandbox running")
		return
	case err != nil:
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer stop()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	ping := time.NewTicker(15 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case f := <-frames:
			b, err := json.Marshal(f)
			if err != nil {
				return
			}
			_, _ = w.Write([]byte("data: "))
			_, _ = w.Write(b)
			_, _ = w.Write([]byte("\n\n"))
			flusher.Flush()
		case <-ping.C:
			_, _ = w.Write([]byte(": ping\n\n"))
			flusher.Flush()
		}
	}
}

// terminalEngagement is the path's engagement id, once the terminal is
// available and the engagement exists; otherwise it writes the refusal.
func (a *API) terminalEngagement(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid engagement id")
		return 0, false
	}
	if a.d.Terminal == nil || a.d.Engagements == nil {
		writeErr(w, http.StatusServiceUnavailable, "the terminal needs a sandbox and Postgres")
		return 0, false
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	if _, err := a.d.Engagements.Get(ctx, id); err != nil {
		writeLookupErr(w, err, "engagement not found")
		return 0, false
	}
	return id, true
}
