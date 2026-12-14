package ticket

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// gitLab files a ticket as an issue in a GitLab project, its priority as a
// "priority::" label.
type gitLab struct{ endpoint }

// Payload is the issue as the issues API takes it.
func (g gitLab) Payload(t Ticket) map[string]any {
	own := t.Labels
	if t.Priority != "" {
		own = append(append([]string{}, own...), "priority::"+t.Priority)
	}
	issue := map[string]any{"title": t.Title, "description": t.Body, "labels": strings.Join(labels(g.cfg.Labels, own), ",")}
	if t.DueDate != nil {
		issue["due_date"] = t.DueDate.UTC().Format(time.DateOnly)
	}
	return issue
}

func (g gitLab) Create(ctx context.Context, t Ticket) (Ref, error) {
	tok, err := g.token()
	if err != nil {
		return Ref{}, err
	}
	var out struct {
		IID    int64  `json:"iid"`
		WebURL string `json:"web_url"`
	}
	rawURL := strings.TrimRight(g.cfg.BaseURL, "/") + "/api/v4/projects/" + url.PathEscape(g.cfg.Project) + "/issues"
	if err := g.post(ctx, rawURL, tok, http.Header{"Private-Token": {tok}}, g.Payload(t), &out); err != nil {
		return Ref{}, err
	}
	if out.IID == 0 {
		return Ref{}, g.fail(tok, "answered with no issue number")
	}
	return Ref{ID: strconv.FormatInt(out.IID, 10), URL: out.WebURL}, nil
}
