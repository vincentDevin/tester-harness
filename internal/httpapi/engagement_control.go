package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"tester-harness/internal/control"
	pgdb "tester-harness/internal/database/postgres"
)

type controlRequest struct {
	Reason      string `json:"reason"`
	By          string `json:"by"`
	HeldBy      string `json:"held_by"`
	ReleasedBy  string `json:"released_by"`
	AbortedBy   string `json:"aborted_by"`
	StopRunning bool   `json:"stop_running"`
}

// readControl decodes an optional body: stopping an engagement never fails
// for want of paperwork.
func readControl(w http.ResponseWriter, r *http.Request) (int64, controlRequest, bool) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid engagement id")
		return 0, controlRequest{}, false
	}
	var req controlRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return 0, controlRequest{}, false
	}
	return id, req, true
}

func firstNonBlank(vals ...string) string {
	for _, v := range vals {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
	}
	return ""
}

// engagementHold puts an engagement on hold: nothing new that reaches the
// target starts until it is released; stop_running also stops running tools.
func (a *API) engagementHold(w http.ResponseWriter, r *http.Request) {
	id, req, ok := readControl(w, r)
	if !ok {
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	eng, err := a.d.Control.Hold(ctx, id, req.Reason, firstNonBlank(req.HeldBy, req.By), req.StopRunning)
	if err != nil {
		writeControlErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, eng)
}

func (a *API) engagementRelease(w http.ResponseWriter, r *http.Request) {
	id, req, ok := readControl(w, r)
	if !ok {
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	eng, err := a.d.Control.Release(ctx, id, firstNonBlank(req.ReleasedBy, req.By))
	if err != nil {
		writeControlErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, eng)
}

// engagementAbort ends an engagement as aborted, unbinding its sessions and
// releasing its sandbox.
func (a *API) engagementAbort(w http.ResponseWriter, r *http.Request) {
	id, req, ok := readControl(w, r)
	if !ok {
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	eng, err := a.d.Control.Abort(ctx, id, req.Reason, firstNonBlank(req.AbortedBy, req.By))
	if err != nil {
		writeControlErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, eng)
}

func writeControlErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, control.ErrUnavailable):
		writeErr(w, http.StatusServiceUnavailable, err.Error())
	case errors.Is(err, pgdb.ErrNotFound):
		writeErr(w, http.StatusNotFound, err.Error())
	case errors.Is(err, pgdb.ErrEngagementFinished), errors.Is(err, pgdb.ErrEngagementHeld), errors.Is(err, pgdb.ErrEngagementNotHeld):
		writeErr(w, http.StatusConflict, err.Error())
	default:
		writeErr(w, http.StatusInternalServerError, err.Error())
	}
}
