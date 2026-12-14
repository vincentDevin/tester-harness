package httpapi

import (
	"encoding/csv"
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"tester-harness/internal/auditchain"
	pgdb "tester-harness/internal/database/postgres"

	"go.uber.org/zap"
)

// activityExportHeader is the CSV header row for GET /api/activity/export.
var activityExportHeader = []string{
	"id", "created_at", "type", "source", "conn_id", "tool_name", "status",
	"duration_ms", "engagement_id", "target_id", "severity", "title",
}

// activityExport streams the activity log as NDJSON (default) or CSV
// (?format=csv), honouring the same filters as activityList. limit defaults to
// 0 (all rows). Rows are written as they arrive; once headers are sent a
// mid-stream error simply ends the response.
func (a *API) activityExport(w http.ResponseWriter, r *http.Request) {
	if a.d.Activity == nil {
		writeErr(w, http.StatusServiceUnavailable, "activity store unavailable")
		return
	}
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "ndjson"
	}
	if format != "ndjson" && format != "csv" {
		writeErr(w, http.StatusBadRequest, "format must be ndjson or csv")
		return
	}

	q := r.URL.Query()
	if q.Get("chain") == "1" {
		a.chainExport(w, r)
		return
	}
	f := pgdb.ActivityFilter{
		Source:   q.Get("source"),
		Type:     q.Get("type"),
		ConnID:   q.Get("conn_id"),
		TargetID: q.Get("target_id"),
		Query:    q.Get("q"),
		Limit:    qInt(r, "limit", 0),
		Offset:   qInt(r, "offset", 0),
	}
	if eid := qInt(r, "engagement_id", 0); eid > 0 {
		f.EngagementID = int64(eid)
	}

	// Exports can legitimately run longer than the 15s API timeout, so bind to
	// the request context only.
	ctx := r.Context()
	flusher, _ := w.(http.Flusher)

	var fn func(pgdb.ActivityEventRow) error
	switch format {
	case "csv":
		w.Header().Set("Content-Type", "text/csv")
		w.Header().Set("Content-Disposition", `attachment; filename="activity.csv"`)
		w.WriteHeader(http.StatusOK)
		cw := csv.NewWriter(w)
		if err := cw.Write(activityExportHeader); err != nil {
			return
		}
		defer cw.Flush()
		fn = func(row pgdb.ActivityEventRow) error {
			err := cw.Write([]string{
				row.ID,
				row.CreatedAt.Format(time.RFC3339),
				row.Type,
				row.Source,
				row.ConnID,
				row.ToolName,
				row.Status,
				strconv.FormatInt(row.DurationMS, 10),
				strconv.FormatInt(row.EngagementID, 10),
				row.TargetID,
				row.Severity,
				row.Title,
			})
			if err == nil && flusher != nil {
				cw.Flush()
				flusher.Flush()
			}
			return err
		}
	default:
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.Header().Set("Content-Disposition", `attachment; filename="activity.ndjson"`)
		w.WriteHeader(http.StatusOK)
		enc := json.NewEncoder(w)
		fn = func(row pgdb.ActivityEventRow) error {
			if err := enc.Encode(row); err != nil {
				return err
			}
			if flusher != nil {
				flusher.Flush()
			}
			return nil
		}
	}

	if err := a.d.Activity.Stream(ctx, f, fn); err != nil && a.d.Logger != nil {
		a.d.Logger.Warn("activity export aborted", zap.String("format", format), zap.Error(err))
	}
}

// chainFilters are the export filters a chain export refuses: a filtered
// export leaves rows out, and cannot be verified.
var chainFilters = []string{"source", "type", "conn_id", "target_id", "q", "engagement_id", "limit", "offset"}

// chainExport streams the sealed chain as NDJSON, one auditchain.Line per row
// in ascending row id, optionally from_id to to_id.
func (a *API) chainExport(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if f := q.Get("format"); f != "" && f != "ndjson" {
		writeErr(w, http.StatusBadRequest, "a chain export is ndjson only")
		return
	}
	for _, name := range chainFilters {
		if q.Has(name) {
			writeErr(w, http.StatusBadRequest, "a chain export takes only a row-id range (from_id, to_id): a filtered export cannot be verified")
			return
		}
	}
	var bounds [2]int64
	for i, name := range []string{"from_id", "to_id"} {
		if v := q.Get(name); v != "" {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < 0 {
				writeErr(w, http.StatusBadRequest, name+" must be a row id")
				return
			}
			bounds[i] = n
		}
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Content-Disposition", `attachment; filename="activity-chain.ndjson"`)
	w.WriteHeader(http.StatusOK)
	enc := json.NewEncoder(w)
	flusher, _ := w.(http.Flusher)
	err := a.d.Activity.StreamChain(r.Context(), bounds[0], bounds[1], func(e auditchain.Entry) error {
		line, err := auditchain.LineOf(e)
		if err == nil {
			err = enc.Encode(line)
		}
		if err == nil && flusher != nil {
			flusher.Flush()
		}
		return err
	})
	if err != nil && a.d.Logger != nil {
		a.d.Logger.Warn("chain export aborted", zap.Error(err))
	}
}
