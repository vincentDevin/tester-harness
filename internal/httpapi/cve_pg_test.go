package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/testkit/pgtest"
)

func TestCVEImportAPI(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	bus := &recordedBus{}
	h := New(Deps{CVEs: pgdb.NewCVEs(pool), ExploitIntel: pgdb.NewExploitIntel(pool), Bus: bus, Logger: zap.NewNop()}).Handler()
	post := func(query, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/cve/import"+query, strings.NewReader(body)))
		return rec
	}
	feed := `{"id": "CVE-2026-50001", "affected": [{"package": {"name": "redis"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "7.0"}, {"fixed": "7.4.9"}]}]}]}` + "\n" +
		`{"id": "GHSA-no-cve"}` + "\n"
	rec := post("?format=osv&by=alice", feed)
	if rec.Code != http.StatusOK {
		t.Fatalf("import = %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		SHA256  string `json:"sha256"`
		Summary struct{ Records, Ignored, Affected int }
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(feed))
	if out.SHA256 != hex.EncodeToString(sum[:]) || out.Summary.Records != 1 || out.Summary.Ignored != 1 || out.Summary.Affected != 1 {
		t.Errorf("import = %+v", out)
	}
	var constraint, by, sha string
	if err := pool.QueryRow(ctx, `SELECT a.constraint_text, s.imported_by, s.sha256 FROM harness.cve_affected a
		JOIN harness.cve_sources s USING (cve_id, source) WHERE a.cve_id = 'CVE-2026-50001'`).Scan(&constraint, &by, &sha); err != nil ||
		constraint != ">= 7.0, < 7.4.9" || by != "alice" || sha != out.SHA256 {
		t.Errorf("stored %q by %q from %s, %v", constraint, by, sha, err)
	}
	if len(bus.published) != 1 || bus.published[0].Payload["sha256"] != out.SHA256 {
		t.Errorf("published %+v", bus.published)
	}

	// A bad record stops the import; the ones before it are kept and counted.
	rec = post("?format=cve5", `[{"cveMetadata": {"cveId": "CVE-2026-50002"}}, {"cveMetadata": 5}]`)
	if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), `"records":1`) {
		t.Errorf("a bad record = %d %s", rec.Code, rec.Body.String())
	}

	small := New(Deps{CVEs: pgdb.NewCVEs(pool), ExploitIntel: pgdb.NewExploitIntel(pool), CVEImportMaxBytes: 16, Logger: zap.NewNop()}).Handler()
	big := httptest.NewRecorder()
	small.ServeHTTP(big, httptest.NewRequest(http.MethodPost, "/api/cve/import?format=osv", strings.NewReader(feed)))
	if big.Code != http.StatusRequestEntityTooLarge || !strings.Contains(big.Body.String(), "CVE_IMPORT_MAX_BYTES") {
		t.Errorf("an upload over the cap = %d %s", big.Code, big.Body.String())
	}
	for query, code := range map[string]int{"": http.StatusBadRequest, "?format=nvd": http.StatusBadRequest} {
		if rec := post(query, feed); rec.Code != code {
			t.Errorf("import%s = %d, want %d", query, rec.Code, code)
		}
	}
	bare := httptest.NewRecorder()
	New(Deps{Logger: zap.NewNop()}).Handler().ServeHTTP(bare, httptest.NewRequest(http.MethodPost, "/api/cve/import?format=osv", strings.NewReader(feed)))
	if bare.Code != http.StatusServiceUnavailable {
		t.Errorf("without Postgres = %d", bare.Code)
	}
}

func TestCVEReadAPI(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "cve-api", Target: "api.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	hosts := pgdb.NewDiscoveredHosts(pool)
	h, err := hosts.UpsertHost(ctx, eng.ID, "198.51.100.30", "", "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hosts.UpsertService(ctx, h, 6379, "tcp", "redis", "Redis key-value store 7.4.8", ""); err != nil {
		t.Fatal(err)
	}
	h2 := New(Deps{CVEs: pgdb.NewCVEs(pool), CVEMatches: pgdb.NewCVEMatches(pool), ExploitIntel: pgdb.NewExploitIntel(pool), Logger: zap.NewNop()}).Handler()
	imp := httptest.NewRecorder()
	h2.ServeHTTP(imp, httptest.NewRequest(http.MethodPost, "/api/cve/import?format=osv", strings.NewReader(
		`{"id": "CVE-2026-80001", "summary": "Lua sandbox escape", "affected": [{"package": {"name": "redis"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "7.0"}, {"fixed": "7.4.9"}]}]}]}`)))
	if imp.Code != http.StatusOK {
		t.Fatalf("import = %d %s", imp.Code, imp.Body.String())
	}
	if _, err := pgdb.NewCVEMatches(pool).Correlate(ctx, eng.ID); err != nil {
		t.Fatal(err)
	}
	id := strconv.FormatInt(eng.ID, 10)
	rec := get(h2, "/api/engagements/"+id+"/cve-matches?cve_id=cve-2026-80001")
	var body struct {
		Items []pgdb.CVEMatch `json:"items"`
		Note  string          `json:"note"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); rec.Code != 200 || err != nil || len(body.Items) != 1 ||
		body.Items[0].Confidence != "version_in_range" || body.Items[0].Port != 6379 || !strings.Contains(body.Note, "discovery sweep") {
		t.Errorf("matches = %d %s", rec.Code, rec.Body.String())
	}
	rec = get(h2, "/api/cve/cve-2026-80001")
	var d pgdb.CVEDetail
	if err := json.Unmarshal(rec.Body.Bytes(), &d); rec.Code != 200 || err != nil || d.Summary != "Lua sandbox escape" || len(d.Sources) != 1 {
		t.Errorf("cve = %d %s", rec.Code, rec.Body.String())
	}
	for path, code := range map[string]int{
		"/api/cve/CVE-2026-89999":                                       http.StatusNotFound,
		"/api/engagements/x/cve-matches":                                http.StatusBadRequest,
		"/api/engagements/" + id + "/cve-matches?min_confidence=likely": http.StatusBadRequest,
	} {
		if rec := get(h2, path); rec.Code != code {
			t.Errorf("%s = %d, want %d", path, rec.Code, code)
		}
	}
	// Triage over REST: promote and dismiss, then their refusals.
	bus := &recordedBus{}
	h3 := New(Deps{CVEs: pgdb.NewCVEs(pool), CVEMatches: pgdb.NewCVEMatches(pool), ExploitIntel: pgdb.NewExploitIntel(pool),
		Priority: pgdb.NewFindingPriority(pool), Bus: bus, Logger: zap.NewNop()}).Handler()
	match := strconv.FormatInt(body.Items[0].ID, 10)
	promote := postJSON(t, h3, "/api/engagements/"+id+"/cve-matches/"+match+"/promote", map[string]any{"by": "alice"})
	var promoted pgdb.CVEMatch
	if err := json.Unmarshal(promote.Body.Bytes(), &promoted); promote.Code != 200 || err != nil || promoted.FindingID == nil || promoted.Status != "promoted" {
		t.Fatalf("promote = %d %s", promote.Code, promote.Body.String())
	}
	if rec, err := pgdb.NewFindingPriority(pool).LatestFor(ctx, *promoted.FindingID); err != nil || rec.FindingID != *promoted.FindingID {
		t.Errorf("the promoted finding has no priority: %+v, %v", rec, err)
	}
	if len(bus.published) != 1 || bus.published[0].Payload["finding_id"] != *promoted.FindingID {
		t.Errorf("published %+v", bus.published)
	}
	for path, tc := range map[string]struct {
		body any
		code int
	}{
		"/api/engagements/" + id + "/cve-matches/" + match + "/promote":  {map[string]any{"by": "bob"}, http.StatusConflict},
		"/api/engagements/" + id + "/cve-matches/" + match + "/dismiss":  {map[string]any{"by": "bob"}, http.StatusConflict},
		"/api/engagements/" + id + "/cve-matches/999999/dismiss":         {map[string]any{"by": "bob"}, http.StatusNotFound},
		"/api/engagements/" + id + "/cve-matches/" + match + "/promote?": {map[string]any{}, http.StatusBadRequest},
		"/api/engagements/x/cve-matches/1/dismiss":                       {map[string]any{"by": "bob"}, http.StatusBadRequest},
	} {
		if rec := postJSON(t, h3, path, tc.body); rec.Code != tc.code {
			t.Errorf("%s = %d %s, want %d", path, rec.Code, rec.Body.String(), tc.code)
		}
	}
	bad := httptest.NewRecorder()
	h3.ServeHTTP(bad, httptest.NewRequest(http.MethodPost, "/api/engagements/"+id+"/cve-matches/"+match+"/dismiss", strings.NewReader("{")))
	if bad.Code != http.StatusBadRequest {
		t.Errorf("a bad body = %d", bad.Code)
	}

	bare := New(Deps{Logger: zap.NewNop()}).Handler()
	if rec := postJSON(t, bare, "/api/engagements/"+id+"/cve-matches/1/dismiss", map[string]any{"by": "bob"}); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("triage without Postgres = %d", rec.Code)
	}
	for _, path := range []string{"/api/cve/CVE-2026-80001", "/api/engagements/" + id + "/cve-matches"} {
		if rec := get(bare, path); rec.Code != http.StatusServiceUnavailable {
			t.Errorf("%s without Postgres = %d", path, rec.Code)
		}
	}
	pool.Close()
	if rec := get(h2, "/api/engagements/"+id+"/cve-matches"); rec.Code != http.StatusInternalServerError {
		t.Errorf("matches with the database gone = %d", rec.Code)
	}
	if rec := postJSON(t, h3, "/api/engagements/"+id+"/cve-matches/"+match+"/dismiss", map[string]any{"by": "bob"}); rec.Code != http.StatusInternalServerError {
		t.Errorf("triage with the database gone = %d", rec.Code)
	}
}

func TestExploitIntelImportAPI(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	bus := &recordedBus{}
	h := New(Deps{CVEs: pgdb.NewCVEs(pool), ExploitIntel: pgdb.NewExploitIntel(pool), Bus: bus, Logger: zap.NewNop()}).Handler()
	post := func(format, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/cve/import?format="+format, strings.NewReader(body)))
		return rec
	}
	if rec := post("kev", `{"dateReleased": "2026-04-02", "vulnerabilities": [{"cveID": "CVE-2026-92001", "dateAdded": "2026-03-01"}]}`); rec.Code != 200 ||
		!strings.Contains(rec.Body.String(), `"records":1`) {
		t.Fatalf("kev = %d %s", rec.Code, rec.Body.String())
	}
	var rows strings.Builder
	rows.WriteString("#model_version:v1,score_date:2026-04-01T00:00:00+0000\ncve,epss,percentile\n")
	for i := range epssBatch + 3 {
		fmt.Fprintf(&rows, "CVE-2026-%d,0.5,0.9\n", 100000+i)
	}
	if rec := post("epss", rows.String()); rec.Code != 200 || !strings.Contains(rec.Body.String(), fmt.Sprintf(`"records":%d`, epssBatch+3)) {
		t.Fatalf("epss = %d %s", rec.Code, rec.Body.String())
	}
	var asOf string
	if err := pool.QueryRow(ctx, `SELECT to_char(epss_as_of, 'YYYY-MM-DD') FROM harness.exploit_intel WHERE cve_id = 'CVE-2026-100000'`).Scan(&asOf); err != nil || asOf != "2026-04-01" {
		t.Errorf("the first batch's score date = %q, %v", asOf, err)
	}
	if len(bus.published) != 2 || bus.published[0].Payload["format"] != "kev" {
		t.Errorf("published %+v", bus.published)
	}
	for format, body := range map[string]string{"kev": `{"title": "x"}`, "epss": "id,score\n"} {
		if rec := post(format, body); rec.Code != http.StatusUnprocessableEntity {
			t.Errorf("a bad %s file = %d %s", format, rec.Code, rec.Body.String())
		}
	}
}
