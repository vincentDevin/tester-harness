package httpapi

import "net/http"

// mcpSessionsList serves GET /api/mcp-sessions: persisted MCP session history.
// ?live=true restricts to sessions still connected; ?limit / ?offset page the
// result. A nil store (no database wired) yields an empty list rather than an
// error so the WebUI view renders cleanly.
func (a *API) mcpSessionsList(w http.ResponseWriter, r *http.Request) {
	if a.d.MCPSessions == nil {
		writeJSON(w, http.StatusOK, map[string]any{"items": []any{}})
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	liveOnly := r.URL.Query().Get("live") == "true"
	rows, err := a.d.MCPSessions.List(ctx, liveOnly, qInt(r, "limit", 100), qInt(r, "offset", 0))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": rows})
}
