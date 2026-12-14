package httpapi

import (
	"mime"
	"net/http"
	"strings"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/evidence"
)

// engagementEvidence lists an engagement's evidence references, with what the
// index knows about each blob.
func (a *API) engagementEvidence(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid engagement id")
		return
	}
	if a.d.EvidenceIndex == nil {
		writeErr(w, http.StatusServiceUnavailable, "evidence index unavailable")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	items, err := a.d.EvidenceIndex.ForEngagement(ctx, id, qInt(r, "limit", 1000))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

// evidenceBlob serves one blob that some row cites, always as a download:
// target-derived bytes are never rendered on the console's origin.
func (a *API) evidenceBlob(w http.ResponseWriter, r *http.Request) {
	sha, ok := evidence.ParseAddress("sha256:" + strings.ToLower(r.PathValue("sha256")))
	if !ok {
		writeErr(w, http.StatusBadRequest, "not a sha256 digest")
		return
	}
	if a.d.EvidenceIndex == nil || a.d.Evidence == nil {
		writeErr(w, http.StatusServiceUnavailable, "evidence store unavailable")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	meta, cited, err := a.d.EvidenceIndex.Cited(ctx, sha)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !cited {
		writeErr(w, http.StatusNotFound, "no evidence with that digest")
		return
	}
	body, err := a.d.Evidence.Get(sha)
	if err != nil {
		writeErr(w, http.StatusNotFound, "the blob is no longer stored")
		return
	}
	contentType := meta.MediaType
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": sha}))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body) //nolint:gosec // G705: served as an attachment with nosniff and a sandboxing CSP
}

// engagementHTTPExchanges lists the HTTP exchanges captured for an
// engagement, oldest first, narrowed by host, path prefix, status or tool run.
func (a *API) engagementHTTPExchanges(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid engagement id")
		return
	}
	if a.d.HTTPExchanges == nil {
		writeErr(w, http.StatusServiceUnavailable, "captured HTTP unavailable")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	q := r.URL.Query()
	items, err := a.d.HTTPExchanges.List(ctx, pgdb.ListHTTPExchangesInput{
		EngagementID: id, Host: q.Get("host"), PathPrefix: q.Get("path_prefix"), Status: qInt(r, "status", 0),
		ExecutionID: q.Get("execution_id"), Protocol: q.Get("protocol"), Limit: qInt(r, "limit", 200),
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": nonNil(items)})
}

// vulnerabilityHTTPExchanges lists the captured HTTP exchanges a finding
// cites as its evidence.
func (a *API) vulnerabilityHTTPExchanges(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid finding id")
		return
	}
	if a.d.HTTPExchanges == nil {
		writeErr(w, http.StatusServiceUnavailable, "captured HTTP unavailable")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	items, err := a.d.HTTPExchanges.CitedBy(ctx, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": nonNil(items)})
}

// nonNil keeps an empty list a list in JSON.
func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}
