package httpapi

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/report"
	"tester-harness/internal/ticket"

	"go.uber.org/zap"
)

// Filing a finding as a ticket is the operator's act, through this API or
// the console; no MCP tool files one. The preview is exactly what the
// tracker is sent, and a filing sends only a ticket that was previewed.

// trackerInfo is a configured tracker as the API shows it: never its URL,
// whose path can carry a secret, or its token.
type trackerInfo struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
	Host string `json:"host"`
}

func infoOf(t ticket.Tracker) trackerInfo {
	return trackerInfo{Name: t.Name(), Kind: t.Kind(), Host: t.Host()}
}

// trackersList lists the configured trackers, by name.
func (a *API) trackersList(w http.ResponseWriter, _ *http.Request) {
	items := []trackerInfo{}
	for _, name := range slices.Sorted(maps.Keys(a.d.Trackers)) {
		items = append(items, infoOf(a.d.Trackers[name]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

// vulnerabilityTickets lists the tickets a finding was filed as.
func (a *API) vulnerabilityTickets(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid finding id")
		return
	}
	if a.d.Engagements == nil || a.d.Tickets == nil {
		writeErr(w, http.StatusServiceUnavailable, "tickets need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	if _, err := a.d.Engagements.GetFinding(ctx, id); err != nil {
		writeLookupErr(w, err, "finding not found")
		return
	}
	items, err := a.d.Tickets.ForFinding(ctx, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"finding_id": id, "items": items})
}

type ticketRequest struct {
	Tracker string `json:"tracker"`
	By      string `json:"by"`
	// GeneratedAt and SHA256 name the previewed ticket a filing sends.
	GeneratedAt time.Time `json:"generated_at"`
	SHA256      string    `json:"sha256"`
}

// outgoing is a ticket as it leaves the harness: what it says, the request
// body the tracker is sent, and that body's digest.
type outgoing struct {
	Tracker     trackerInfo         `json:"tracker"`
	Title       string              `json:"title"`
	Body        string              `json:"body"`
	Priority    string              `json:"priority,omitempty"`
	DueDate     string              `json:"due_date,omitempty"`
	Payload     map[string]any      `json:"payload"`
	GeneratedAt time.Time           `json:"generated_at"`
	SHA256      string              `json:"sha256"`
	Filed       *pgdb.FindingTicket `json:"filed,omitempty"`

	ticket       ticket.Ticket
	engagementID int64
}

// ticketCall reads a ticket request on a finding and the tracker it names;
// it has answered when ok is false.
func (a *API) ticketCall(w http.ResponseWriter, r *http.Request) (id int64, req ticketRequest, tr ticket.Tracker, ok bool) {
	if id, ok = pathInt64(r, "id"); !ok {
		writeErr(w, http.StatusBadRequest, "invalid finding id")
		return
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return id, req, nil, false
	}
	if a.d.Engagements == nil || a.d.Report == nil || a.d.Tickets == nil {
		writeErr(w, http.StatusServiceUnavailable, "tickets need Postgres")
		return id, req, nil, false
	}
	req.By = strings.TrimSpace(req.By)
	if tr = a.d.Trackers[strings.TrimSpace(req.Tracker)]; tr == nil {
		names := strings.Join(slices.Sorted(maps.Keys(a.d.Trackers)), ", ")
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("no tracker is named %q; configured: %s", req.Tracker, cmp.Or(names, "none")))
		return id, req, nil, false
	}
	return id, req, tr, true
}

// compose is the finding's ticket for the tracker as of at: the report's
// ticket profile and a link back to the finding in the console, when its
// address is set, all of it through the secret redactor.
func (a *API) compose(ctx context.Context, id int64, tr ticket.Tracker, at time.Time) (outgoing, error) {
	f, err := a.d.Engagements.GetFinding(ctx, id)
	if err != nil {
		return outgoing{}, err
	}
	rep, err := a.d.Report.Build(ctx, f.EngagementID, report.BuildOptions{GeneratedAt: at, FindingID: id})
	if err != nil {
		return outgoing{}, err
	}
	shaped, err := report.ForProfile(rep, report.ProfileTicket)
	if err != nil {
		return outgoing{}, err
	}
	var doc bytes.Buffer
	if err := report.NewCoreReporter().Render(ctx, &doc, rep, report.FormatMarkdown, report.ProfileTicket); err != nil {
		return outgoing{}, err
	}
	if a.d.ConsoleURL != "" {
		fmt.Fprintf(&doc, "[Finding #%d in the console](%s/#/findings/%d)\n", id, strings.TrimRight(a.d.ConsoleURL, "/"), id)
	}
	g := shaped.Findings[0]
	t := ticket.Ticket{
		Title:    a.d.Redactor.MaskText(cmp.Or(strings.TrimSpace(g.Title), fmt.Sprintf("Finding #%d", id))),
		Body:     a.d.Redactor.MaskText(doc.String()),
		Priority: g.Priority,
		DueDate:  g.DueDate,
	}
	out := outgoing{Tracker: infoOf(tr), Title: t.Title, Body: t.Body, Priority: t.Priority, Payload: tr.Payload(t),
		GeneratedAt: at, ticket: t, engagementID: f.EngagementID}
	if t.DueDate != nil {
		out.DueDate = t.DueDate.UTC().Format(time.DateOnly)
	}
	sent, _ := json.Marshal(out.Payload) // strings, a list and a date: it cannot fail
	sum := sha256.Sum256(sent)
	out.SHA256 = hex.EncodeToString(sum[:])
	return out, nil
}

// vulnerabilityTicketPreview returns the finding's ticket for a tracker
// exactly as it would leave the harness, and the ticket already filed with
// the tracker, if there is one. It stores and sends nothing.
func (a *API) vulnerabilityTicketPreview(w http.ResponseWriter, r *http.Request) {
	id, _, tr, ok := a.ticketCall(w, r)
	if !ok {
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	out, err := a.compose(ctx, id, tr, time.Now().UTC().Truncate(time.Second))
	if err != nil {
		writeLookupErr(w, err, "finding not found")
		return
	}
	switch filed, err := a.d.Tickets.Get(ctx, id, tr.Name()); {
	case err == nil:
		out.Filed = &filed
	case !errors.Is(err, pgdb.ErrNotFound):
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// vulnerabilityTicketFile files the finding with a tracker, sending the
// ticket its preview showed: generated_at and sha256 name it, and a ticket
// that would now read differently is refused. A finding already filed with
// the tracker returns that ticket.
func (a *API) vulnerabilityTicketFile(w http.ResponseWriter, r *http.Request) {
	id, req, tr, ok := a.ticketCall(w, r)
	if !ok {
		return
	}
	if req.By == "" {
		writeErr(w, http.StatusBadRequest, "by is required: who is filing the ticket")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	switch filed, err := a.d.Tickets.Get(ctx, id, tr.Name()); {
	case err == nil:
		writeJSON(w, http.StatusOK, map[string]any{"ticket": filed, "created": false})
		return
	case !errors.Is(err, pgdb.ErrNotFound):
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if req.SHA256 == "" || req.GeneratedAt.IsZero() {
		writeErr(w, http.StatusBadRequest, "file the ticket that was previewed: send the preview's generated_at and sha256")
		return
	}
	out, err := a.compose(ctx, id, tr, req.GeneratedAt)
	if err != nil {
		writeLookupErr(w, err, "finding not found")
		return
	}
	if out.SHA256 != strings.ToLower(strings.TrimSpace(req.SHA256)) {
		writeErr(w, http.StatusConflict, "the ticket is not the one previewed: the finding or the tracker changed since; preview it again")
		return
	}
	filed, created, err := a.d.Tickets.File(ctx, id, tr.Name(), req.By, func(ctx context.Context) (string, string, error) {
		ref, err := tr.Create(ctx, out.ticket)
		return ref.ID, ref.URL, err
	})
	switch {
	case errors.Is(err, ticket.ErrTracker):
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	case err != nil:
		a.d.Logger.Error("A ticket was not filed", zap.Int64("finding_id", id), zap.String("tracker", tr.Name()), zap.Error(err))
		writeLookupErr(w, err, "finding not found")
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
		a.publish(events.ActivityEvent{
			Type: events.TypeTicketCreated, EngagementID: out.engagementID,
			Title:   fmt.Sprintf("Finding #%d filed with %s as %s by %s", id, filed.Tracker, filed.ExternalID, filed.CreatedBy),
			Payload: map[string]any{"finding_id": id, "tracker": filed.Tracker, "external_id": filed.ExternalID, "by": filed.CreatedBy},
		})
	}
	writeJSON(w, status, map[string]any{"ticket": filed, "created": created})
}
