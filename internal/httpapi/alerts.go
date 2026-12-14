package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/google/uuid"

	"tester-harness/internal/alerting"
	pgdb "tester-harness/internal/database/postgres"
)

// alertWebhookRequest is the snake_case request body for creating/updating an
// alert webhook. It maps onto pgdb.AlertWebhookInput (which carries no JSON tags).
type alertWebhookRequest struct {
	Name             string   `json:"name"`
	URL              string   `json:"url"`
	Format           string   `json:"format"`
	Enabled          bool     `json:"enabled"`
	EventTypes       []string `json:"event_types"`
	MinSeverity      string   `json:"min_severity"`
	Secret           string   `json:"secret"`
	DiscordUsername  string   `json:"discord_username"`
	DiscordAvatarURL string   `json:"discord_avatar_url"`
	// Options replace the target's options; omitted keeps them.
	Options map[string]any `json:"options"`
}

// validate checks the target with the validators every surface shares, and
// puts its format and options in stored form; cur is the target it updates,
// whose options and secret an update keeps when it omits them. It writes the
// 400 when the target is refused.
func (r *alertWebhookRequest) validate(w http.ResponseWriter, cur *pgdb.AlertWebhook) bool {
	format, err := alerting.ValidateTarget(r.URL, r.Format)
	if err == nil && r.Options == nil && cur != nil {
		r.Options = cur.Options
	}
	var opts map[string]any
	if err == nil {
		opts, err = alerting.ValidateOptions(r.URL, format, r.Options)
	}
	if err == nil && r.Secret == "" && (cur == nil || !cur.HasSecret) {
		switch {
		case format == alerting.FormatTelegram:
			err = errors.New("a telegram target needs its bot token as the secret")
		case opts[alerting.OptionUsername] != nil:
			err = errors.New("an email target that signs in needs its password as the secret")
		}
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, "target: "+err.Error())
		return false
	}
	r.Format, r.Options = format, opts
	return true
}

func (r alertWebhookRequest) input() pgdb.AlertWebhookInput {
	return pgdb.AlertWebhookInput{
		Name:             r.Name,
		URL:              r.URL,
		Format:           r.Format,
		Enabled:          r.Enabled,
		EventTypes:       r.EventTypes,
		MinSeverity:      r.MinSeverity,
		Secret:           r.Secret,
		DiscordUsername:  r.DiscordUsername,
		DiscordAvatarURL: r.DiscordAvatarURL,
		Options:          r.Options,
	}
}

// alertsList lists configured alert webhooks (secrets are never serialized).
func (a *API) alertsList(w http.ResponseWriter, r *http.Request) {
	if a.d.AlertWebhooks == nil {
		writeJSON(w, http.StatusOK, map[string]any{"items": []any{}})
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	rows, err := a.d.AlertWebhooks.List(ctx)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if rows == nil {
		rows = []pgdb.AlertWebhook{}
	}
	for i := range rows {
		rows[i].Options = alerting.PublicOptions(rows[i].Options)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": rows})
}

// alertsCreate creates an alert webhook; name and url are required.
func (a *API) alertsCreate(w http.ResponseWriter, r *http.Request) {
	var req alertWebhookRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if strings.TrimSpace(req.Name) == "" || strings.TrimSpace(req.URL) == "" {
		writeErr(w, http.StatusBadRequest, "name and url are required")
		return
	}
	if !req.validate(w, nil) {
		return
	}
	if a.d.AlertWebhooks == nil {
		writeErr(w, http.StatusServiceUnavailable, "alert webhooks unavailable")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	wh, err := a.d.AlertWebhooks.Create(ctx, uuid.NewString(), req.input())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	wh.Options = alerting.PublicOptions(wh.Options)
	writeJSON(w, http.StatusCreated, wh)
}

// alertsUpdate replaces an alert webhook's settings by id.
func (a *API) alertsUpdate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeErr(w, http.StatusBadRequest, "invalid webhook id")
		return
	}
	var req alertWebhookRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if a.d.AlertWebhooks == nil {
		writeErr(w, http.StatusServiceUnavailable, "alert webhooks unavailable")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	cur, err := a.d.AlertWebhooks.Get(ctx, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !req.validate(w, cur) {
		return
	}
	ok, err := a.d.AlertWebhooks.Update(ctx, id, req.input())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeErr(w, http.StatusNotFound, "webhook not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"updated": true})
}

// alertsDelete removes an alert webhook by id.
func (a *API) alertsDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeErr(w, http.StatusBadRequest, "invalid webhook id")
		return
	}
	if a.d.AlertWebhooks == nil {
		writeErr(w, http.StatusServiceUnavailable, "alert webhooks unavailable")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	ok, err := a.d.AlertWebhooks.Delete(ctx, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeErr(w, http.StatusNotFound, "webhook not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}
