package httpapi

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"tester-harness/internal/catalogue"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/execgate"
	"tester-harness/internal/mcp"
	"tester-harness/internal/report"
	"tester-harness/internal/testkit/pgtest"
)

// pgFixture is the API wired to a fresh database holding one engagement.
type pgFixture struct {
	pool *pgdb.Pool
	deps Deps
	eng  pgdb.Engagement
	id   string // the engagement id as a path segment
}

func newPGFixture(t *testing.T) *pgFixture {
	t.Helper()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	t.Cleanup(pool.Close)

	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	eng, err := engs.Start(ctx, pgdb.Engagement{
		Name: "api-fixture", Target: "app.example.com", RoleID: "Default",
		Scope: json.RawMessage(`{"hostnames":["app.example.com"]}`),
	})
	if err != nil {
		t.Fatalf("start engagement: %v", err)
	}
	auths := pgdb.NewAuthorizations(pool)
	keys := pgdb.NewAPIKeys(pool)
	return &pgFixture{
		pool: pool,
		eng:  eng,
		id:   strconv.FormatInt(eng.ID, 10),
		deps: Deps{
			Engagements:    engs,
			Priority:       pgdb.NewFindingPriority(pool),
			Authorizations: auths,
			Activity:       pgdb.NewActivityEvents(pool),
			Detections:     pgdb.NewDetectionResults(pool),
			Attempts:       pgdb.NewExploitAttempts(pool),
			Catalogue:      pgdb.NewExploitCatalogue(pool),
			Payloads:       pgdb.NewPayloadArtifacts(pool),
			Campaign:       pgdb.NewCampaignTechniques(pool),
			Report:         report.NewBuilder(engs, pgdb.NewToolRuns(pool), auths),
			Hosts:          pgdb.NewDiscoveredHosts(pool),
			OSINTAssets:    pgdb.NewOSINTAssets(pool),
			Research:       pgdb.NewResearchNotes(pool),
			Jobs:           pgdb.NewScheduledJobs(pool),
			JobRuns:        pgdb.NewJobRuns(pool),
			Bus:            events.NewMemBusWithDrain(nil, 10, events.DrainConfig{}, zap.NewNop()),
			Server:         mcp.NewServer(zap.NewNop()),
			APIKeys:        keys,
			KeyManager:     execgate.NewAPIKeyManager(keys, zap.NewNop()),
			AlertWebhooks:  pgdb.NewAlertWebhooks(pool),
			MCPSessions:    pgdb.NewMCPSessions(pool),
			InterceptRules: pgdb.NewInterceptRules(pool),
			RoEs:           pgdb.NewRoEs(pool),
			Operators:      pgdb.NewOperators(pool),
			Signoffs:       pgdb.NewSignoffs(pool),
		},
	}
}

func decode[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode %q: %v", rec.Body.String(), err)
	}
	return v
}

// items is the {"items":[...]} list envelope most read routes return.
type items struct {
	Items []map[string]any `json:"items"`
	Total *int             `json:"total"`
}

// mustOK GETs path, requires a 200 and decodes the body.
func mustOK[T any](t *testing.T, h http.Handler, path string) T {
	t.Helper()
	rec := get(h, path)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d: %s", path, rec.Code, rec.Body.String())
	}
	return decode[T](t, rec)
}

func wantItems(t *testing.T, h http.Handler, path string, n int) []map[string]any {
	t.Helper()
	got := mustOK[items](t, h, path)
	if got.Items == nil || len(got.Items) != n {
		t.Fatalf("GET %s items = %v, want %d", path, got.Items, n)
	}
	return got.Items
}

func TestReadRoutesServeSeededRows(t *testing.T) {
	t.Parallel()
	f := newPGFixture(t)
	ctx := context.Background()
	d := f.deps
	engID := f.eng.ID

	findingID, _, err := d.Engagements.RecordFinding(ctx, pgdb.RecordFindingInput{
		EngagementID: engID, TargetID: f.eng.TargetID, Title: "Reflected XSS in search",
		Severity: "HIGH", Fingerprint: "fp-xss", Status: "confirmed", ATTCKTechniqueID: "T1059",
	})
	if err != nil {
		t.Fatalf("record finding: %v", err)
	}
	att, err := d.Attempts.Record(ctx, pgdb.RecordAttemptInput{
		EngagementID: engID, TargetAsset: "app.example.com:443", Technique: "exploit/multi/http/example_rce",
		Catalogue: catalogue.SourceMetasploit, ATTCKTechniqueID: "T1190",
		Mode: pgdb.AttemptModeDryRun, Outcome: pgdb.OutcomePlanned,
	})
	if err != nil {
		t.Fatalf("record attempt: %v", err)
	}
	if _, err := d.Detections.Record(ctx, pgdb.RecordDetectionInput{
		EngagementID: engID, ExploitAttemptID: att.ID, AttemptExecutedAt: time.Now(),
		ATTCKTechniqueID: "T1190", Source: "manual", Verdict: "detected", QueryStatus: "answered", AlertRef: "alert-1", AlertCount: 1,
	}); err != nil {
		t.Fatalf("record detection: %v", err)
	}
	if _, err := d.Catalogue.Replace(ctx, catalogue.SourceMetasploit, []catalogue.Entry{{
		Catalogue: catalogue.SourceMetasploit, CatalogueVersion: "6.4.0",
		Module: "exploit/windows/smb/ms17_010_eternalblue", Name: "EternalBlue",
		Rank: catalogue.RankAverage, Platform: "Windows",
		CVEs: []string{"CVE-2017-0144"}, ATTCKTechniqueIDs: []string{"T1210"}, Ports: []int{445},
	}}); err != nil {
		t.Fatalf("import catalogue: %v", err)
	}
	if _, err := d.Payloads.Record(ctx, pgdb.RecordPayloadInput{
		EngagementID: engID, TargetAsset: "app.example.com", Payload: "linux/x64/shell_reverse_tcp",
		Format: "elf", Status: pgdb.PayloadRefused, PolicyDecision: "no signed authorization",
	}); err != nil {
		t.Fatalf("record payload: %v", err)
	}
	for _, a := range [][2]string{{"subdomain", "www.app.example.com"}, {"url", "https://app.example.com/login"}} {
		if _, err := d.OSINTAssets.Upsert(ctx, engID, a[0], a[1], "crt_sh"); err != nil {
			t.Fatalf("upsert asset: %v", err)
		}
	}
	if _, err := d.Research.Append(ctx, pgdb.ResearchNote{
		EngagementID: engID, Topic: "recon", Heading: "Edge", Body: "A CDN fronts the login page.",
	}); err != nil {
		t.Fatalf("append note: %v", err)
	}
	hostID, err := d.Hosts.UpsertHost(ctx, engID, "192.0.2.10", "app.example.com", "nmap")
	if err != nil {
		t.Fatalf("upsert host: %v", err)
	}
	if _, err := d.Hosts.UpsertService(ctx, hostID, 443, "tcp", "https", "nginx", ""); err != nil {
		t.Fatalf("upsert service: %v", err)
	}
	job, err := d.Jobs.Create(ctx, pgdb.ScheduledJob{
		Name: "nightly discovery", EngagementID: &engID, Kind: pgdb.JobKindDiscovery,
		Spec: json.RawMessage(`{}`), Cron: "0 2 * * *", Enabled: true,
	})
	if err != nil {
		t.Fatalf("create job: %v", err)
	}
	if _, err := d.JobRuns.Start(ctx, job.ID, &engID); err != nil {
		t.Fatalf("start run: %v", err)
	}
	if err := d.Activity.Insert(ctx, pgdb.ActivityEventInsert{
		EventID: "ev-1", EventType: "tool_call", Source: "mcp", EngagementID: engID,
		ToolName: "nmap", Status: "completed", Title: "nmap app.example.com",
	}); err != nil {
		t.Fatalf("insert activity: %v", err)
	}
	if err := d.MCPSessions.Insert(ctx, pgdb.MCPSessionInsert{ID: "conn-1", Transport: "http", ClientName: "client-a"}); err != nil {
		t.Fatalf("insert session: %v", err)
	}

	h := New(d).Handler()
	eng := "/api/engagements/" + f.id

	sum := mustOK[map[string]any](t, h, "/api/analytics/summary")
	for _, k := range []string{"summary", "activity_by_type", "bus", "mcp_connections"} {
		if _, ok := sum[k]; !ok {
			t.Errorf("analytics summary lacks %q: %v", k, sum)
		}
	}
	wantItems(t, h, "/api/activity?type=tool_call&engagement_id="+f.id, 1)
	wantItems(t, h, "/api/activity?type=llm_call", 0)
	if got := mustOK[items](t, h, "/api/engagements?status=in_progress"); got.Total == nil || *got.Total != 1 {
		t.Errorf("engagements total = %v, want 1", got.Total)
	}

	if it := wantItems(t, h, eng+"/findings", 1); it[0]["title"] != "Reflected XSS in search" {
		t.Errorf("finding = %v", it[0])
	}
	if it := wantItems(t, h, eng+"/detection", 1); it[0]["verdict"] != "detected" {
		t.Errorf("detection = %v", it[0])
	}
	// The grid lists techniques from findings and attempts even with no declared campaign.
	if rec := get(h, eng+"/coverage"); rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), "T1059") || !strings.Contains(rec.Body.String(), "T1190") {
		t.Errorf("coverage = %d: %s", rec.Code, rec.Body.String())
	}
	rep := mustOK[map[string]json.RawMessage](t, h, eng+"/report")
	if _, ok := rep["engagement"]; !ok || !strings.Contains(string(rep["findings"]), "Reflected XSS") {
		t.Errorf("report = %v", rep)
	}
	// JSON is the report narrowed to its profile; markdown is the document.
	if rec := get(h, eng+"/report?profile=exec"); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Reflected XSS") ||
		strings.Contains(rec.Body.String(), `"attempts"`) {
		t.Errorf("exec json = %d: %s", rec.Code, rec.Body.String())
	}
	for _, c := range []struct{ query, want, not string }{
		{"?format=markdown", "## Evidence appendix", "## Act now"},
		{"?format=Markdown&profile=exec", "## Act now", "## Evidence appendix"},
	} {
		rec := get(h, eng+"/report"+c.query)
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "text/markdown; charset=utf-8" ||
			!strings.Contains(rec.Body.String(), c.want) || strings.Contains(rec.Body.String(), c.not) {
			t.Errorf("report%s = %d %q, want a markdown document with %q", c.query, rec.Code, rec.Header().Get("Content-Type"), c.want)
		}
	}
	for query, want := range map[string]int{
		"?profile=board":                                          http.StatusBadRequest,
		"?profile=board&format=markdown":                          http.StatusBadRequest,
		"?format=pdf":                                             http.StatusBadRequest,
		"?baseline_engagement_id=x":                               http.StatusBadRequest,
		"?baseline_engagement_id=999999":                          http.StatusNotFound,
		"?baseline_engagement_id=" + strconv.FormatInt(engID, 10): http.StatusBadRequest,
		"?baseline_engagement_id=0&profile=x":                     http.StatusBadRequest,
	} {
		if rec := get(h, eng+"/report"+query); rec.Code != want {
			t.Errorf("report%s = %d, want %d: %s", query, rec.Code, want, rec.Body.String())
		}
	}
	if rec := get(h, "/api/engagements/999999/report"); rec.Code != http.StatusNotFound {
		t.Errorf("an unknown engagement's report = %d, want 404", rec.Code)
	}
	fid := strconv.FormatInt(findingID, 10)
	if rec := get(h, eng+"/report?profile=disclosure&format=markdown&withhold_poc=true&timeline=2026-03-16+Reported+to+the+vendor&timeline=2026-03-01+Found"); rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), "| 2026-03-01 | Found |\n| 2026-03-16 | Reported to the vendor |") ||
		!strings.Contains(rec.Body.String(), "Withheld: the proof of concept") {
		t.Errorf("disclosure = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := get(h, eng+"/report?profile=ticket&format=markdown&finding_id="+fid); rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), "## Remediation") {
		t.Errorf("ticket = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := get(h, eng+"/report?profile=bounty&format=markdown&finding_id="+fid); rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), "# Reflected XSS in search") || !strings.Contains(rec.Body.String(), "## Steps to reproduce") {
		t.Errorf("bounty = %d: %s", rec.Code, rec.Body.String())
	}
	for query, want := range map[string]int{
		"?profile=bounty":                             http.StatusBadRequest,
		"?finding_id=" + fid:                          http.StatusBadRequest,
		"?finding_id=x&profile=bounty":                http.StatusBadRequest,
		"?profile=bounty&finding_id=999999":           http.StatusNotFound,
		"?profile=bounty&program_severity=high":       http.StatusBadRequest,
		"?profile=disclosure&timeline=March+reported": http.StatusBadRequest,
		"?profile=disclosure&withhold_poc=maybe":      http.StatusBadRequest,
		"?credits=someone":                            http.StatusBadRequest,
		"?profile=ticket":                             http.StatusBadRequest,
	} {
		if rec := get(h, eng+"/report"+query); rec.Code != want {
			t.Errorf("report%s = %d, want %d: %s", query, rec.Code, want, rec.Body.String())
		}
	}
	retest, err := d.Engagements.Start(ctx, pgdb.Engagement{Name: "retest", Target: f.eng.Target, Scope: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/engagements/" + strconv.FormatInt(retest.ID, 10) + "/report?format=markdown&baseline_engagement_id=" + strconv.FormatInt(engID, 10)
	if rec := get(h, path); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "# Remediation verification") ||
		!strings.Contains(rec.Body.String(), "Reflected XSS") {
		t.Errorf("retest report = %d: %s", rec.Code, rec.Body.String())
	}

	vuln := mustOK[map[string]any](t, h, "/api/vulnerabilities/"+strconv.FormatInt(findingID, 10))
	if vuln["severity"] != "HIGH" {
		t.Errorf("vulnerability = %v", vuln)
	}
	if rec := get(h, "/api/vulnerabilities/999999"); rec.Code != http.StatusNotFound {
		t.Errorf("missing vulnerability = %d, want 404", rec.Code)
	}
	if got := mustOK[items](t, h, "/api/vulnerabilities?severity=HIGH&engagement_id="+f.id); got.Total == nil || *got.Total != 1 {
		t.Errorf("vulnerabilities total = %v, want 1", got.Total)
	}

	if it := wantItems(t, h, eng+"/hosts", 1); it[0]["address"] != "192.0.2.10" {
		t.Errorf("host = %v", it[0])
	}
	if it := wantItems(t, h, "/api/jobs", 1); it[0]["name"] != "nightly discovery" {
		t.Errorf("job = %v", it[0])
	}
	if it := wantItems(t, h, "/api/jobs/"+strconv.FormatInt(job.ID, 10)+"/runs", 1); it[0]["status"] == "" {
		t.Errorf("run = %v", it[0])
	}

	wantItems(t, h, "/api/payloads", 1)
	if it := wantItems(t, h, "/api/payloads?engagement_id="+f.id, 1); it[0]["format"] != "elf" {
		t.Errorf("payload = %v", it[0])
	}

	ov := mustOK[map[string]json.RawMessage](t, h, "/api/exploits?source=metasploit")
	if string(ov["lab_source"]) != `"metasploit"` || !strings.Contains(string(ov["lab"]), "EternalBlue") ||
		!strings.Contains(string(ov["sources"]), "metasploit") || !strings.Contains(string(ov["attempts"]), "example_rce") {
		t.Errorf("exploits overview = %v", ov)
	}
	if ov := mustOK[map[string]any](t, h, "/api/exploits"); ov["lab_source"] != "lab-research" {
		t.Errorf("default lab source = %v", ov["lab_source"])
	}
	for _, q := range []string{"cve=CVE-2017-0144", "attck=T1210", "port=445", "product=eternalblue"} {
		if it := wantItems(t, h, "/api/exploits/search?"+q, 1); it[0]["module"] != "exploit/windows/smb/ms17_010_eternalblue" {
			t.Errorf("search %s = %v", q, it[0])
		}
	}
	wantItems(t, h, "/api/exploits/search", 0) // an empty filter never dumps the catalogue
	if got := mustOK[map[string]any](t, h, "/api/exploits/attempts/"+strconv.FormatInt(att.ID, 10)); got["attck_technique_id"] != "T1190" {
		t.Errorf("attempt = %v", got)
	}
	if rec := get(h, "/api/exploits/attempts/999999"); rec.Code != http.StatusNotFound {
		t.Errorf("missing attempt = %d, want 404", rec.Code)
	}

	if it := wantItems(t, h, eng+"/osint-assets?kind=subdomain", 1); it[0]["value"] != "www.app.example.com" {
		t.Errorf("asset = %v", it[0])
	}
	res := mustOK[struct {
		Counts map[string]int   `json:"asset_counts"`
		Assets []map[string]any `json:"assets"`
		Notes  []map[string]any `json:"notes"`
	}](t, h, eng+"/research")
	if res.Counts["subdomain"] != 1 || res.Counts["url"] != 1 || len(res.Assets) != 2 || len(res.Notes) != 1 {
		t.Errorf("research = %+v", res)
	}
	if res := mustOK[map[string]json.RawMessage](t, h, eng+"/research?topic=exploitation"); string(res["notes"]) != "[]" {
		t.Errorf("topic filter kept %s", res["notes"])
	}
	md := get(h, eng+"/research?format=markdown")
	if md.Code != http.StatusOK || !strings.HasPrefix(md.Header().Get("Content-Type"), "text/markdown") ||
		!strings.Contains(md.Body.String(), "api-fixture") || !strings.Contains(md.Body.String(), "CDN fronts") {
		t.Errorf("research markdown = %d %s: %s", md.Code, md.Header().Get("Content-Type"), md.Body.String())
	}

	if it := wantItems(t, h, "/api/mcp-sessions?live=true", 1); it[0]["client_name"] != "client-a" {
		t.Errorf("session = %v", it[0])
	}
	wantItems(t, h, "/api/mcp-connections", 0)
	if v := mustOK[map[string]any](t, h, "/api/audit/verify"); v["intact"] != true {
		t.Errorf("audit = %v", v)
	}
}

func TestAlertWebhooksCRUD(t *testing.T) {
	t.Parallel()
	h := New(newPGFixture(t).deps).Handler()
	const secret = "hmac-shared-secret"

	rec := call(h, http.MethodPost, "/api/alerts", `{"name":"ops","url":"https://hooks.example.com/a","format":"generic",`+
		`"enabled":true,"event_types":["finding_recorded"],"min_severity":"high","secret":"`+secret+`"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d: %s", rec.Code, rec.Body.String())
	}
	created := decode[map[string]any](t, rec)
	id, _ := created["id"].(string)
	if id == "" || created["has_secret"] != true || strings.Contains(rec.Body.String(), secret) {
		t.Fatalf("created = %s; want an id, has_secret and no secret", rec.Body.String())
	}
	if rec := call(h, http.MethodPost, "/api/alerts", `{"name":"ops","url":"ftp://files.example.com/"}`); rec.Code != http.StatusBadRequest {
		t.Errorf("ftp url = %d, want 400", rec.Code)
	}
	if rec := call(h, http.MethodPut, "/api/alerts/"+id, `{"name":"ops","url":"https://hooks.example.com/a","format":"syslog"}`); rec.Code != http.StatusBadRequest {
		t.Errorf("update with syslog as format = %d, want 400", rec.Code)
	}

	list := get(h, "/api/alerts")
	if it := decode[items](t, list); len(it.Items) != 1 || it.Items[0]["min_severity"] != "high" || strings.Contains(list.Body.String(), secret) {
		t.Errorf("list = %s", list.Body.String())
	}

	if rec := call(h, http.MethodPut, "/api/alerts/"+id, `{"name":"ops-renamed","url":"syslog+tcp://siem.example.com:6514","enabled":false}`); rec.Code != http.StatusOK {
		t.Fatalf("update = %d: %s", rec.Code, rec.Body.String())
	}
	if it := decode[items](t, get(h, "/api/alerts")); it.Items[0]["name"] != "ops-renamed" || it.Items[0]["enabled"] != false || it.Items[0]["format"] != "generic" {
		t.Errorf("after update = %v", it.Items[0])
	}
	if rec := call(h, http.MethodPut, "/api/alerts/"+id, `{"url":"https://"}`); rec.Code != http.StatusBadRequest {
		t.Errorf("hostless url = %d, want 400", rec.Code)
	}
	if rec := call(h, http.MethodPut, "/api/alerts/no-such", `{"url":"https://hooks.example.com/b"}`); rec.Code != http.StatusNotFound {
		t.Errorf("update unknown = %d, want 404", rec.Code)
	}

	if rec := call(h, http.MethodDelete, "/api/alerts/"+id, ""); rec.Code != http.StatusOK || decode[map[string]bool](t, rec)["deleted"] != true {
		t.Errorf("delete = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := call(h, http.MethodDelete, "/api/alerts/"+id, ""); rec.Code != http.StatusNotFound {
		t.Errorf("delete twice = %d, want 404", rec.Code)
	}
	wantItems(t, h, "/api/alerts", 0)
}

func TestAPIKeysLifecycle(t *testing.T) {
	t.Parallel()
	h := New(newPGFixture(t).deps).Handler()

	rec := call(h, http.MethodPost, "/api/api-keys", `{"name":"client-a","role":"recon","ttl_hours":24}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d: %s", rec.Code, rec.Body.String())
	}
	created := decode[map[string]any](t, rec)
	key, _ := created["key"].(string)
	id, _ := created["id"].(string)
	if !strings.HasPrefix(key, execgate.APIKeyPrefix) || id == "" || created["key_prefix"] != key[:12] ||
		created["role"] != "recon" || created["expires_at"] == nil {
		t.Fatalf("created = %v", created)
	}
	if _, leaked := created["key_hash"]; leaked {
		t.Error("the create response carries the key hash")
	}

	list := get(h, "/api/api-keys")
	if it := decode[items](t, list); len(it.Items) != 1 || it.Items[0]["name"] != "client-a" || strings.Contains(list.Body.String(), key) {
		t.Errorf("list = %s", list.Body.String())
	}

	if rec := call(h, http.MethodDelete, "/api/api-keys/"+id, ""); rec.Code != http.StatusOK || decode[map[string]bool](t, rec)["revoked"] != true {
		t.Errorf("revoke = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := call(h, http.MethodDelete, "/api/api-keys/"+id, ""); rec.Code != http.StatusNotFound {
		t.Errorf("revoke twice = %d, want 404", rec.Code)
	}
	if it := decode[items](t, get(h, "/api/api-keys")); it.Items[0]["revoked_at"] == nil {
		t.Errorf("revoked key = %v", it.Items[0])
	}
}

func TestActivityExportFormats(t *testing.T) {
	t.Parallel()
	f := newPGFixture(t)
	ctx := context.Background()
	for i, tool := range []string{"nmap", "httpx"} {
		if err := f.deps.Activity.Insert(ctx, pgdb.ActivityEventInsert{
			EventID: "ev-" + tool, EventType: "tool_call", Source: "mcp", EngagementID: f.eng.ID,
			ToolName: tool, Status: "completed", Title: "run " + tool, DurationMS: int64(100 * (i + 1)),
		}); err != nil {
			t.Fatalf("insert: %v", err)
		}
	}
	h := New(f.deps).Handler()

	rec := get(h, "/api/activity/export?engagement_id="+f.id)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/x-ndjson" {
		t.Fatalf("ndjson = %d %s", rec.Code, rec.Header().Get("Content-Type"))
	}
	lines := strings.Split(strings.TrimSpace(rec.Body.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("ndjson lines = %d, want 2: %s", len(lines), rec.Body.String())
	}
	for _, l := range lines {
		var row map[string]any
		if err := json.Unmarshal([]byte(l), &row); err != nil || row["type"] != "tool_call" {
			t.Errorf("ndjson row %q: %v", l, err)
		}
	}

	rec = get(h, "/api/activity/export?format=csv&type=tool_call")
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "text/csv" ||
		!strings.Contains(rec.Header().Get("Content-Disposition"), "activity.csv") {
		t.Fatalf("csv = %d %v", rec.Code, rec.Header())
	}
	rows, err := csv.NewReader(strings.NewReader(rec.Body.String())).ReadAll()
	if err != nil || len(rows) != 3 || strings.Join(rows[0], ",") != strings.Join(activityExportHeader, ",") {
		t.Fatalf("csv rows = %v (%v)", rows, err)
	}
	if rows[1][8] != f.id || (rows[1][5] != "nmap" && rows[1][5] != "httpx") {
		t.Errorf("csv row = %v", rows[1])
	}

	if rec := get(h, "/api/activity/export?source=webui"); rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Errorf("filtered export = %d %q, want empty", rec.Code, rec.Body.String())
	}
	if rec := get(h, "/api/activity/export?format=xml"); rec.Code != http.StatusBadRequest {
		t.Errorf("xml = %d, want 400", rec.Code)
	}
}

// TestStoreFailures closes the pool under a fully wired API: every route must
// answer with an error status (or its documented degraded body), never a
// panic or a 200 that hides the failure.
func TestStoreFailures(t *testing.T) {
	t.Parallel()
	f := newPGFixture(t)
	h := New(f.deps).Handler()
	f.pool.Close()

	for _, c := range []struct {
		method, path, body string
		want               int
	}{
		{http.MethodGet, "/api/activity", "", 500},
		{http.MethodGet, "/api/engagements", "", 500},
		{http.MethodGet, "/api/engagements/1", "", 500},
		{http.MethodGet, "/api/engagements/1/findings", "", 500},
		{http.MethodGet, "/api/engagements/1/detection", "", 500},
		{http.MethodGet, "/api/engagements/1/report", "", 500},
		{http.MethodGet, "/api/engagements/1/hosts", "", 500},
		{http.MethodGet, "/api/engagements/1/osint-assets", "", 500},
		{http.MethodGet, "/api/engagements/1/research", "", 500},
		{http.MethodGet, "/api/engagements/1/roe", "", 500},
		{http.MethodPut, "/api/engagements/1/roe/draft", `{"document":{"scope":{"hostnames":["app.example.com"]}}}`, 500},
		{http.MethodGet, "/api/jobs", "", 500},
		{http.MethodGet, "/api/jobs/1/runs", "", 500},
		{http.MethodGet, "/api/vulnerabilities", "", 500},
		{http.MethodGet, "/api/vulnerabilities/1", "", 500},
		{http.MethodGet, "/api/payloads", "", 500},
		{http.MethodGet, "/api/payloads?engagement_id=1", "", 500},
		{http.MethodGet, "/api/exploits/search?cve=CVE-2017-0144", "", 500},
		{http.MethodGet, "/api/exploits/attempts/1", "", 500},
		{http.MethodGet, "/api/mcp-sessions", "", 500},
		{http.MethodGet, "/api/audit/verify", "", 500},
		{http.MethodGet, "/api/authorizations", "", 500},
		{http.MethodGet, "/api/intercept-rules", "", 500},
		{http.MethodDelete, "/api/intercept-rules/1", "", 500},
		{http.MethodGet, "/api/api-keys", "", 500},
		{http.MethodPost, "/api/api-keys", `{"name":"client-a"}`, 500},
		{http.MethodDelete, "/api/api-keys/k", "", 500},
		{http.MethodGet, "/api/alerts", "", 500},
		{http.MethodPost, "/api/alerts", `{"name":"ops","url":"https://hooks.example.com/a"}`, 500},
		{http.MethodPut, "/api/alerts/a", `{"url":"https://hooks.example.com/a"}`, 500},
		{http.MethodDelete, "/api/alerts/a", "", 500},
	} {
		rec := call(h, c.method, c.path, c.body)
		if rec.Code != c.want {
			t.Errorf("%s %s = %d, want %d: %s", c.method, c.path, rec.Code, c.want, rec.Body.String())
			continue
		}
		if msg := decode[map[string]string](t, rec)["error"]; msg == "" {
			t.Errorf("%s %s: no error message in %s", c.method, c.path, rec.Body.String())
		}
	}

	// Aggregate views drop the sections they could not read.
	if sum := mustOK[map[string]any](t, h, "/api/analytics/summary"); sum["summary"] != nil || sum["bus"] == nil {
		t.Errorf("summary = %v, want only the in-memory sections", sum)
	}
	if ov := mustOK[map[string]any](t, h, "/api/exploits"); ov["sources"] != nil || ov["attempts"] != nil {
		t.Errorf("exploits overview = %v, want no store sections", ov)
	}
	mustOK[map[string]any](t, h, "/api/engagements/1/coverage")
	// Headers are already sent when an export fails, so it ends empty.
	if rec := get(h, "/api/activity/export"); rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Errorf("export = %d %q", rec.Code, rec.Body.String())
	}
}
