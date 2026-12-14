package httpapi

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/detrules"
	"tester-harness/internal/events"
	"tester-harness/internal/selfpack"
)

// DefaultDetectionPackMaxBytes caps one pack upload when no cap is set.
const DefaultDetectionPackMaxBytes int64 = 64 << 20

const detectionImportTimeout = 2 * time.Minute

// detectionPacksImport imports a detection-rule pack from a multipart upload:
// an `archive` file (zip, tar or tar.gz) plus name / version / license / source
// fields. The archive is read in memory and parsed, its rules are stored, and
// nothing is written to disk.
func (a *API) detectionPacksImport(w http.ResponseWriter, r *http.Request) {
	if a.d.Packs == nil {
		writeErr(w, http.StatusServiceUnavailable, "detection packs need Postgres")
		return
	}
	limit := a.d.DetectionPackMaxBytes
	if limit <= 0 {
		limit = DefaultDetectionPackMaxBytes
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	// A maxMemory equal to the byte cap keeps the whole multipart in memory, so
	// no part is spooled to a temp file.
	if err := r.ParseMultipartForm(limit); err != nil { //nolint:gosec // G120: the body is capped by http.MaxBytesReader just above
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeErr(w, http.StatusRequestEntityTooLarge,
				fmt.Sprintf("the upload is over the %d-byte limit (DETECTION_PACK_MAX_BYTES)", limit))
			return
		}
		writeErr(w, http.StatusBadRequest, "expected multipart/form-data with an `archive` file: "+err.Error())
		return
	}
	meta := detrules.PackMeta{
		Name:    strings.TrimSpace(r.FormValue("name")),
		Version: strings.TrimSpace(r.FormValue("version")),
		License: strings.TrimSpace(r.FormValue("license")),
		Source:  strings.TrimSpace(r.FormValue("source")),
	}
	if meta.Name == "" {
		writeErr(w, http.StatusBadRequest, "a `name` field is required")
		return
	}
	file, _, err := r.FormFile("archive")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "missing the `archive` file part")
		return
	}
	defer file.Close()
	archive, err := io.ReadAll(file)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	pack, rules, skipped, err := detrules.Import(archive, meta, detrules.Limits{MaxBytes: limit})
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), detectionImportTimeout)
	defer cancel()
	stored, err := a.d.Packs.Import(ctx, toImportInput(pack, rules, actorOr(r.FormValue("by"))))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	a.publish(events.ActivityEvent{
		Type:  events.TypeDetectionPackImported,
		Title: fmt.Sprintf("Detection pack %q imported: %d rule(s), %d skipped", stored.Name, stored.RuleCount, stored.SkippedCount),
		Payload: map[string]any{
			"pack": stored.Name, "version": stored.Version, "archive_sha256": stored.ArchiveSHA256,
			"rule_count": stored.RuleCount, "skipped_count": stored.SkippedCount, "by": stored.ImportedBy,
		},
	})
	writeJSON(w, http.StatusOK, map[string]any{"pack": stored, "skipped": skipped})
}

// detectionsSelf serves the harness's own detection signatures as a zip, so a
// defender can load the rules that catch tester-harness by design: the rules
// rendered from the opsec profile (the drift test keeps them matching the
// committed copy) plus the README.
func (a *API) detectionsSelf(w http.ResponseWriter, _ *http.Request) {
	entries := make([]zipEntry, 0)
	for _, rule := range selfpack.SigmaRules() {
		entries = append(entries, zipEntry{name: strings.TrimPrefix(rule.Path, "pack/"), body: []byte(rule.Body)})
	}
	if readme := selfpack.Readme(); readme != "" {
		entries = append(entries, zipEntry{name: "README.md", body: []byte(readme)})
	}
	writeZip(w, "tester-harness-self-detections.zip", entries)
}

// detectionPacksList returns the imported packs, newest first.
func (a *API) detectionPacksList(w http.ResponseWriter, r *http.Request) {
	if a.d.Packs == nil {
		writeErr(w, http.StatusServiceUnavailable, "detection packs need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	packs, err := a.d.Packs.ListPacks(ctx, 0)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"packs": packs})
}

// toImportInput maps the parsed pack and rules onto the store's import input.
func toImportInput(pack detrules.Pack, rules []detrules.Rule, by string) pgdb.ImportPackInput {
	in := pgdb.ImportPackInput{
		Name:          pack.Name,
		Version:       pack.Version,
		License:       pack.License,
		Source:        pack.Source,
		ArchiveSHA256: pack.ArchiveSHA256,
		ATTCKVersion:  pack.ATTCKVersion,
		SkippedCount:  pack.SkippedCount,
		ImportedBy:    by,
	}
	for _, r := range rules {
		in.Rules = append(in.Rules, pgdb.ImportRuleInput{
			RuleUID:           r.RuleUID,
			Format:            r.Format,
			Title:             r.Title,
			Level:             r.Level,
			Status:            r.Status,
			LogSource:         r.LogSource,
			Techniques:        r.Techniques,
			UnknownTechniques: r.UnknownTechniques,
			Body:              r.Body,
			BodySHA256:        r.BodySHA256,
			Path:              r.Path,
			Evaluable:         r.Evaluable,
			ParseNote:         r.ParseNote,
		})
	}
	return in
}
