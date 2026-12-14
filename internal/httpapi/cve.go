package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"go.uber.org/zap"

	"tester-harness/internal/cve"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
)

// DefaultCVEImportMaxBytes caps one advisory upload when no cap is set.
const DefaultCVEImportMaxBytes int64 = 256 << 20

// cveImportTimeout bounds one import: a feed can hold many records.
const cveImportTimeout = 10 * time.Minute

// cveImport reads advisory records from the body (one JSON object, an array,
// or newline-delimited objects) in the format given, and keeps each with
// its source and the digest of the upload. No network request is made.
func (a *API) cveImport(w http.ResponseWriter, r *http.Request) {
	format := r.URL.Query().Get("format")
	if format != cve.FormatOSV && format != cve.FormatCVE5 && format != cve.FormatKEV && format != cve.FormatEPSS {
		writeErr(w, http.StatusBadRequest, "format must be osv, cve5, kev or epss")
		return
	}
	if a.d.CVEs == nil || a.d.ExploitIntel == nil {
		writeErr(w, http.StatusServiceUnavailable, "CVE data needs Postgres")
		return
	}
	limit := a.d.CVEImportMaxBytes
	if limit <= 0 {
		limit = DefaultCVEImportMaxBytes
	}
	spool, sum, err := spoolUpload(http.MaxBytesReader(w, r.Body, limit))
	if spool != nil {
		defer func() { _ = spool.Close(); _ = os.Remove(spool.Name()) }()
	}
	var tooBig *http.MaxBytesError
	switch {
	case errors.As(err, &tooBig):
		writeErr(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("the upload is over the %d-byte limit (CVE_IMPORT_MAX_BYTES)", limit))
		return
	case err != nil:
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), cveImportTimeout)
	defer cancel()
	from := pgdb.CVEImport{Source: format, SHA256: sum, ImportedBy: actorOr(r.URL.Query().Get("by")), At: time.Now()}
	var summary cve.Summary
	switch format {
	case cve.FormatKEV, cve.FormatEPSS:
		summary, err = a.importIntel(ctx, spool, format, sum)
	default:
		summary, err = cve.Import(spool, format, func(rec cve.Record) error { return a.d.CVEs.Put(ctx, rec, from) })
	}
	if err != nil {
		// Records before the bad one are kept; the summary says how many.
		a.d.Logger.Warn("A CVE import stopped", zap.String("format", format), zap.String("sha256", sum), zap.Error(err))
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": err.Error(), "sha256": sum, "summary": summary})
		return
	}
	a.publish(events.ActivityEvent{
		Type:    events.TypeCVEImported,
		Title:   fmt.Sprintf("%d CVE record(s) imported from %s data", summary.Records, format),
		Payload: map[string]any{"format": format, "sha256": sum, "records": summary.Records, "ignored": summary.Ignored, "unordered": summary.Unordered, "by": from.ImportedBy},
	})
	writeJSON(w, http.StatusOK, map[string]any{"format": format, "sha256": sum, "summary": summary})
}

// epssBatch is how many EPSS scores are stored at once.
const epssBatch = 5000

// importIntel puts a known exploited catalogue in force, or stores an EPSS
// score file; each fact keeps the snapshot's day and the upload's digest.
func (a *API) importIntel(ctx context.Context, r io.Reader, format, sum string) (cve.Summary, error) {
	if format == cve.FormatKEV {
		entries, asOf, err := cve.ParseKEV(r)
		if err != nil {
			return cve.Summary{}, err
		}
		if err := a.d.ExploitIntel.PutKEV(ctx, entries, asOf, sum); err != nil {
			return cve.Summary{}, err
		}
		return cve.Summary{Records: len(entries)}, nil
	}
	// The score date comes in the file's first line, before any row.
	var s cve.Summary
	var batch []cve.EPSSEntry
	asOf := ""
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		err := a.d.ExploitIntel.PutEPSS(ctx, batch, asOf, sum)
		s.Records, batch = s.Records+len(batch), batch[:0]
		return err
	}
	date, err := cve.ParseEPSS(r, func(e cve.EPSSEntry) error {
		batch = append(batch, e)
		if len(batch) == epssBatch {
			return flush()
		}
		return nil
	}, func(d string) { asOf = d })
	if err != nil {
		return s, err
	}
	asOf = date
	return s, flush()
}

// spoolUpload copies body to a temporary file, hashing it as it goes, and
// returns the file rewound to its start.
func spoolUpload(body io.Reader) (*os.File, string, error) {
	f, err := os.CreateTemp("", "cve-import-")
	if err != nil {
		return nil, "", err
	}
	h := sha256.New()
	if _, err := io.Copy(f, io.TeeReader(body, h)); err != nil {
		return f, "", err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return f, "", err
	}
	return f, hex.EncodeToString(h.Sum(nil)), nil
}

// cveGet returns what is held about a CVE: each source's import, ranges and
// severities, and every engagement's assertions about it.
func (a *API) cveGet(w http.ResponseWriter, r *http.Request) {
	if a.d.CVEs == nil {
		writeErr(w, http.StatusServiceUnavailable, "CVE data needs Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	detail, err := a.d.CVEs.Get(ctx, strings.ToUpper(r.PathValue("id")), 0)
	if err != nil {
		writeLookupErr(w, err, "no data names that CVE")
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

// engagementCVEMatches lists the CVEs that may touch the engagement's
// discovered services, strongest first.
func (a *API) engagementCVEMatches(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid engagement id")
		return
	}
	if a.d.CVEMatches == nil {
		writeErr(w, http.StatusServiceUnavailable, "CVE matches need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	q := r.URL.Query()
	items, err := a.d.CVEMatches.List(ctx, id, pgdb.ListCVEMatches{CVE: strings.ToUpper(q.Get("cve_id")), MinConfidence: q.Get("min_confidence"), Limit: qInt(r, "limit", 0)})
	switch {
	case errors.Is(err, pgdb.ErrConfidence):
		writeErr(w, http.StatusBadRequest, "min_confidence "+err.Error())
		return
	case err != nil:
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "note": "Only services a discovery sweep recorded are matched."})
}

type cveTriageRequest struct {
	By   string `json:"by"`
	Note string `json:"note"`
}

// cveMatchDismiss sets a match aside: it stays set aside when the
// engagement is matched again.
func (a *API) cveMatchDismiss(w http.ResponseWriter, r *http.Request) {
	a.cveMatchTriage(w, r, "dismissed")
}

// cveMatchPromote makes a match a finding of its engagement, and decides
// the finding's priority.
func (a *API) cveMatchPromote(w http.ResponseWriter, r *http.Request) {
	a.cveMatchTriage(w, r, "promoted")
}

func (a *API) cveMatchTriage(w http.ResponseWriter, r *http.Request, to string) {
	engID, ok := pathInt64(r, "id")
	matchID, ok2 := pathInt64(r, "match")
	if !ok || !ok2 {
		writeErr(w, http.StatusBadRequest, "invalid engagement or match id")
		return
	}
	var req cveTriageRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if strings.TrimSpace(req.By) == "" {
		writeErr(w, http.StatusBadRequest, "by: who is deciding")
		return
	}
	if a.d.CVEMatches == nil {
		writeErr(w, http.StatusServiceUnavailable, "CVE matches need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	var m pgdb.CVEMatch
	var err error
	if to == "promoted" {
		m, err = a.d.CVEMatches.Promote(ctx, engID, matchID, req.By)
	} else {
		m, err = a.d.CVEMatches.Dismiss(ctx, engID, matchID, req.By, req.Note)
	}
	switch {
	case errors.Is(err, pgdb.ErrNotFound):
		writeErr(w, http.StatusNotFound, "no such match in the engagement")
		return
	case errors.Is(err, pgdb.ErrMatchTriaged):
		writeErr(w, http.StatusConflict, err.Error())
		return
	case err != nil:
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	payload := map[string]any{"match_id": m.ID, "cve_id": m.CVE, "service_id": m.ServiceID, "status": to, "by": req.By}
	if m.FindingID != nil {
		payload["finding_id"] = *m.FindingID
		if a.d.Priority != nil {
			if _, err := a.d.Priority.Recompute(ctx, *m.FindingID); err != nil {
				a.d.Logger.Warn("A promoted CVE's finding has no priority yet", zap.Int64("finding_id", *m.FindingID), zap.Error(err))
			}
		}
	}
	a.publish(events.ActivityEvent{
		Type: events.TypeCVEMatchTriaged, EngagementID: engID,
		Title:   fmt.Sprintf("%s on %s:%d %s by %s", m.CVE, m.Address, m.Port, to, req.By),
		Payload: payload,
	})
	writeJSON(w, http.StatusOK, m)
}
