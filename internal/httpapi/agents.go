package httpapi

import "net/http"

// engagementAgents breaks an engagement's actions down by the client key
// behind them: sessions, tool calls, refusals, findings and exploit attempts,
// with the share no client key can be named for (the shared admin token,
// local stdio) last.
func (a *API) engagementAgents(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid engagement id")
		return
	}
	if a.d.Engagements == nil {
		writeErr(w, http.StatusServiceUnavailable, "engagements need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	if _, err := a.d.Engagements.Get(ctx, id); err != nil {
		writeLookupErr(w, err, "engagement not found")
		return
	}
	agents, err := a.d.Engagements.Agents(ctx, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"engagement_id": id, "agents": agents})
}
