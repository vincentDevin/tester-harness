package httpapi

import (
	"bytes"
	"cmp"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/report"
)

// engagementReport builds the engagement's report for a profile. format=json,
// the default, is the report itself, narrowed to the profile;
// format=markdown is the rendered document. baseline_engagement_id makes it
// a retest report against that earlier engagement; finding_id and
// program_severity name the finding a one-finding profile reports; timeline
// ("YYYY-MM-DD event", repeated), credits and withhold_poc are a disclosure's.
func (a *API) engagementReport(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid engagement id")
		return
	}
	if a.d.Report == nil {
		writeErr(w, http.StatusServiceUnavailable, "report builder unavailable")
		return
	}
	q := r.URL.Query()
	format := strings.ToLower(strings.TrimSpace(q.Get("format")))
	switch format {
	case "":
		format = report.FormatJSON
	case report.FormatJSON, report.FormatMarkdown:
	default:
		writeErr(w, http.StatusBadRequest, "format must be json or markdown")
		return
	}
	var baseline int64
	if v := q.Get("baseline_engagement_id"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 || n == id {
			writeErr(w, http.StatusBadRequest, "baseline_engagement_id must be another engagement's id")
			return
		}
		baseline = n
	}

	opts := report.BuildOptions{GeneratedAt: time.Now(), ProgramSeverity: q.Get("program_severity")}
	if v := q.Get("finding_id"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 {
			writeErr(w, http.StatusBadRequest, "invalid finding_id")
			return
		}
		opts.FindingID = n
	}
	if q.Has("timeline") || q.Has("credits") || q.Has("withhold_poc") {
		var timeline []report.TimelineEntry
		for _, v := range q["timeline"] {
			date, event, _ := strings.Cut(v, " ")
			timeline = append(timeline, report.TimelineEntry{Date: date, Event: event})
		}
		withhold, err := strconv.ParseBool(cmp.Or(q.Get("withhold_poc"), "false"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "withhold_poc must be true or false")
			return
		}
		if opts.Advisory, err = report.NewAdvisory(timeline, q.Get("credits"), withhold); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	ctx, cancel := reqCtx(r)
	defer cancel()
	var (
		rep report.Report
		err error
	)
	if baseline > 0 {
		rep, err = a.d.Report.BuildRetest(ctx, baseline, id, opts)
	} else {
		rep, err = a.d.Report.Build(ctx, id, opts)
	}
	switch {
	case errors.Is(err, pgdb.ErrNotFound):
		writeErr(w, http.StatusNotFound, err.Error())
		return
	case errors.Is(err, report.ErrProgramSeverity):
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	case err != nil:
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	profile := q.Get("profile")
	shaped, err := report.ForProfile(rep, profile)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if format == report.FormatJSON {
		writeJSON(w, http.StatusOK, shaped)
		return
	}
	var doc bytes.Buffer
	if err := report.NewCoreReporter().Render(ctx, &doc, rep, format, profile); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	_, _ = w.Write(doc.Bytes())
}
