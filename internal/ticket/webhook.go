package ticket

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

// webhook posts a ticket as JSON to an endpoint that files it and answers
// with its reference: {"id": ..., "url": ...}. The token, when there is one,
// is sent as a bearer token.
type webhook struct{ endpoint }

// Payload is the ticket as the webhook receives it.
func (w webhook) Payload(t Ticket) map[string]any {
	body := map[string]any{"title": t.Title, "body": t.Body, "labels": labels(w.cfg.Labels, t.Labels), "priority": t.Priority}
	if t.DueDate != nil {
		body["due_date"] = t.DueDate.UTC().Format(time.DateOnly)
	}
	return body
}

func (w webhook) Create(ctx context.Context, t Ticket) (Ref, error) {
	tok, err := w.token()
	if err != nil {
		return Ref{}, err
	}
	header := http.Header{}
	if tok != "" {
		header.Set("Authorization", "Bearer "+tok)
	}
	var out struct {
		ID  json.RawMessage `json:"id"`
		URL string          `json:"url"`
	}
	if err := w.post(ctx, w.cfg.BaseURL, tok, header, w.Payload(t), &out); err != nil {
		return Ref{}, err
	}
	var id string
	if json.Unmarshal(out.ID, &id) != nil {
		id = string(out.ID)
	}
	if id = strings.TrimSpace(id); id == "" || id == "null" {
		return Ref{}, w.fail(tok, "answered with no id, so the ticket's reference cannot be kept")
	}
	return Ref{ID: id, URL: out.URL}, nil
}
