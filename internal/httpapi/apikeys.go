package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
)

// --- per-client API keys ---

// apiKeysList lists client API keys (never the plaintext, only the prefix).
func (a *API) apiKeysList(w http.ResponseWriter, r *http.Request) {
	if a.d.KeyManager == nil || !a.d.KeyManager.Enabled() {
		writeJSON(w, http.StatusOK, map[string]any{"items": []any{}})
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	rows, err := a.d.KeyManager.List(ctx)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": rows})
}

// apiKeysCreateReq is the POST /api/api-keys body.
type apiKeysCreateReq struct {
	Name     string `json:"name"`
	Role     string `json:"role"`
	TTLHours int    `json:"ttl_hours"`
}

// apiKeysCreate mints a key. The plaintext is returned only in this response
// and is never stored or logged here.
func (a *API) apiKeysCreate(w http.ResponseWriter, r *http.Request) {
	var req apiKeysCreateReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Name == "" {
		writeErr(w, http.StatusBadRequest, "name is required")
		return
	}
	if a.d.KeyManager == nil || !a.d.KeyManager.Enabled() {
		writeErr(w, http.StatusServiceUnavailable, "api key manager unavailable")
		return
	}
	var ttl time.Duration
	if req.TTLHours > 0 {
		ttl = time.Duration(req.TTLHours) * time.Hour
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	plaintext, row, err := a.d.KeyManager.Generate(ctx, req.Name, req.Role, ttl)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Project the row through its JSON tags and keep only the creation fields.
	out := map[string]any{}
	if b, err := json.Marshal(row); err == nil {
		var full map[string]any
		if json.Unmarshal(b, &full) == nil {
			for _, k := range []string{"id", "name", "key_prefix", "role", "created_at", "expires_at"} {
				out[k] = full[k]
			}
		}
	}
	out["key"] = plaintext
	writeJSON(w, http.StatusCreated, out)
}

// apiKeysRevoke revokes a key by its UUID string id.
func (a *API) apiKeysRevoke(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeErr(w, http.StatusBadRequest, "invalid key id")
		return
	}
	if a.d.KeyManager == nil || !a.d.KeyManager.Enabled() {
		writeErr(w, http.StatusServiceUnavailable, "api key manager unavailable")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	ok, err := a.d.KeyManager.Revoke(ctx, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeErr(w, http.StatusNotFound, "key not found or already revoked")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revoked": true})
}

// apiKeysDeclare records what the operator declares drives a client key: the
// agent's model and prompt version. The server cannot observe either, so the
// declaration, and who made it, is what attribution rests on.
func (a *API) apiKeysDeclare(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		AgentModel    string `json:"agent_model"`
		PromptVersion string `json:"prompt_version"`
		By            string `json:"by"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.By = strings.TrimSpace(req.By); req.By == "" {
		writeErr(w, http.StatusBadRequest, "by is required: who is declaring this")
		return
	}
	if a.d.APIKeys == nil {
		writeErr(w, http.StatusServiceUnavailable, "api keys need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	key, err := a.d.APIKeys.Declare(ctx, id, pgdb.APIKeyDeclaration{AgentModel: req.AgentModel, PromptVersion: req.PromptVersion,
		Audit: func(k pgdb.APIKeyRow) []events.ActivityEvent {
			return []events.ActivityEvent{{
				Type: events.TypeClientKeyDeclared, Source: events.SourceOperator, Status: events.StatusCompleted,
				Title: fmt.Sprintf("Client key %s declared as %s (%s) by %s", k.Name, nonEmpty(k.AgentModel), nonEmpty(k.PromptVersion), req.By),
				Payload: map[string]any{"api_key_id": k.ID, "name": k.Name, "agent_model": k.AgentModel,
					"prompt_version": k.PromptVersion, "by": req.By},
			}}
		}})
	if err != nil {
		writeLookupErr(w, err, "active api key not found")
		return
	}
	for _, ev := range key.Audited {
		a.publish(ev)
	}
	writeJSON(w, http.StatusOK, key)
}

func nonEmpty(s string) string {
	if s == "" {
		return "unset"
	}
	return s
}
