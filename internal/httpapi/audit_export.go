package httpapi

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"tester-harness/internal/auditbundle"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/report"
)

// engagementExport answers with an engagement's bundle: a tar of its record
// whose manifest the instance key signs. depth=audit, the default, is what a
// third party verifies its conduct from; depth=full, of a finished
// engagement only, adds its report, findings and working record, and with
// include=evidence,authorization the evidence blobs its index cites and the
// authorization's document. An
// engagement with rows not yet sealed is refused unless allow_unsealed=1,
// when the manifest counts them. The export is recorded, with the manifest's
// digest and who asked.
func (a *API) engagementExport(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid engagement id")
		return
	}
	q := r.URL.Query()
	depth := cmp.Or(q.Get("depth"), auditbundle.DepthAudit)
	if depth != auditbundle.DepthAudit && depth != auditbundle.DepthFull {
		writeErr(w, http.StatusBadRequest, "depth must be audit or full")
		return
	}
	opts := pgdb.AuditExportOptions{Depth: depth, Harness: a.d.Version, Settings: a.d.ExportSettings, InstanceKey: a.d.InstanceKey}
	for _, what := range strings.Split(q.Get("include"), ",") {
		switch strings.TrimSpace(what) {
		case "":
		case "evidence":
			opts.Blob = a.d.Evidence.Get
		case "authorization":
			opts.AuthorizationDocument = true
		default:
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("include %q: want evidence or authorization", what))
			return
		}
	}
	if depth == auditbundle.DepthAudit && (opts.Blob != nil || opts.AuthorizationDocument) {
		writeErr(w, http.StatusBadRequest, "include is for depth=full: an audit bundle holds no evidence or documents")
		return
	}
	if a.d.Exports == nil || a.d.InstanceSigner == nil || (depth == auditbundle.DepthFull && a.d.Report == nil) ||
		(opts.Blob != nil && a.d.Evidence == nil) {
		writeErr(w, http.StatusServiceUnavailable, "export unavailable")
		return
	}
	var req struct {
		By string `json:"by"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, http.StatusBadRequest, "invalid body: "+err.Error())
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	at := time.Now().UTC().Truncate(time.Second)
	opts.ExportedAt = at
	m, members, err := a.d.Exports.Record(ctx, id, opts)
	if err == nil && depth == auditbundle.DepthFull {
		var rendered []auditbundle.Content
		rendered, err = a.reportMembers(ctx, id, at)
		members = append(members, rendered...)
	}
	switch {
	case errors.Is(err, pgdb.ErrNotFound):
		writeErr(w, http.StatusNotFound, "engagement not found")
		return
	case errors.Is(err, pgdb.ErrNotFinished):
		writeErr(w, http.StatusConflict, err.Error())
		return
	case err != nil:
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	case m.Assurance.Unsealed > 0 && q.Get("allow_unsealed") != "1":
		writeErr(w, http.StatusConflict, fmt.Sprintf("engagement %d has %d rows not yet sealed: export again in a few seconds, or pass allow_unsealed=1 to record them as unsealed", id, m.Assurance.Unsealed))
		return
	}
	var bundle bytes.Buffer
	sum, err := auditbundle.Write(&bundle, m, members, a.d.InstanceSigner)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	by := strings.TrimSpace(req.By)
	if by == "" {
		by = "admin"
	}
	title := "Audit bundle exported"
	if depth == auditbundle.DepthFull {
		title = "Full bundle exported"
	}
	a.publish(events.ActivityEvent{Type: events.TypeEngagementExported, EngagementID: id, Title: title,
		Payload: map[string]any{"depth": depth, "manifest_sha256": sum, "bytes": bundle.Len(), "unsealed": m.Assurance.Unsealed, "by": by}})
	w.Header().Set("Content-Type", "application/x-tar")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="engagement-%d-%s.tar"`, id, depth))
	w.Header().Set("X-Manifest-SHA256", sum)
	_, _ = w.Write(bundle.Bytes())
}

// reportMembers are a full bundle's report: the technical profile as a
// document and as JSON, generated at the export's time so the same record
// renders the same.
func (a *API) reportMembers(ctx context.Context, id int64, at time.Time) ([]auditbundle.Content, error) {
	rep, err := a.d.Report.Build(ctx, id, report.BuildOptions{GeneratedAt: at})
	if err != nil {
		return nil, err
	}
	var doc bytes.Buffer
	err = report.NewCoreReporter().Render(ctx, &doc, rep, report.FormatMarkdown, report.ProfileTechnical)
	js, jerr := json.MarshalIndent(rep, "", "  ") // the technical profile is the whole report
	if err = cmp.Or(err, jerr); err != nil {
		return nil, err
	}
	return []auditbundle.Content{
		{Kind: auditbundle.KindReport, Data: doc.Bytes(), Records: 1},
		{Kind: auditbundle.KindReportJSON, Data: append(js, '\n'), Records: 1},
	}, nil
}
