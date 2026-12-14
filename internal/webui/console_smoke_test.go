//go:build browser

package webui

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/security"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/remote"

	"tester-harness/internal/attest"
	"tester-harness/internal/subject"
)

// smokeChromeEnv names a running browser's debugging address (host:port) to
// drive instead of starting a local Chrome.
const smokeChromeEnv = "HARNESS_SMOKE_CHROME"

// consoleAPI stands in for the harness API: canned lists, a stream the test
// pushes events into, and a count of every request by path and query.
type consoleAPI struct {
	mu        sync.Mutex
	hits      map[string]int
	findings  []map[string]any
	keys      []map[string]any             // operator alice's enrolled keys
	pubs      map[string]ed25519.PublicKey // the same keys, by key id
	enrolErr  error                        // why the last enrolment was refused
	prepared  map[string]bool              // RoE statements prepared, base64
	roe       map[string]any               // engagement 1's RoE in force, once signed
	signErr   error                        // why the last RoE sign-off was refused
	held      map[string]any               // engagement 1's hold, while held
	controls  []string                     // hold and release requests, in order
	decision  string                       // how approval 1 was decided, once it was
	answered  string                       // checkpoint 1's signed answer, once given
	history   []map[string]any             // finding 1's history
	triaged   []string                     // finding 1's changes, as applied
	cveTriage map[string]map[string]any    // engagement 1's CVE matches' triage, by match id
	retest    map[string]any               // engagement 1's retest run, once set up
	checked   []map[string]any             // what the run showed, per finding
	secret    string                       // the secret the run was started with
	authz     map[string]any               // engagement 1's authorization, when it has one
	recorded  map[string]string            // the last authorization recorded, field by field
	status    string                       // engagement 1's status, when not in progress
	alert     map[string]any               // the last alert target added
	ticket    map[string]any               // finding 1's ticket, once filed
	filing    map[string]any               // the request that filed it
	sent      []map[string]any             // lines sent to engagement 1's session, as received
	pack      map[string]string            // the last detection pack imported, field by field
	review    map[string]any               // generated rule 1's review, once made
	panes     int                          // pane streams open now
	// The research-loop fixtures: one score card and one lesson candidate,
	// with the decision the console made.
	lessonStatus string
	lessonWhy    string
	pocStatus    string
	pocSigned    bool
	pocRejected  string
	capStaged    bool
	capAdopted   bool
	capRejected  string
	events       chan []byte
	quit         chan struct{}
}

func newConsoleAPI() *consoleAPI {
	return &consoleAPI{
		hits:     map[string]int{},
		pubs:     map[string]ed25519.PublicKey{},
		prepared: map[string]bool{},
		findings: []map[string]any{finding(1, "Seed finding")},
		events:   make(chan []byte, 8),
		quit:     make(chan struct{}),
	}
}

// capturedSHA names the captured exchange the fake harness serves, and
// shotSHA its screenshot of finding 1.
var (
	capturedSHA = strings.Repeat("c", 64)
	grpcSHA     = strings.Repeat("e", 64)
	shotSHA     = strings.Repeat("d", 64)
)

// shotPNG is a 40x24 PNG, as the harness serves a screenshot.
func shotPNG() []byte {
	img := image.NewRGBA(image.Rect(0, 0, 40, 24))
	for x := 0; x < 40; x++ {
		img.Set(x, 12, color.RGBA{R: 200, A: 255})
	}
	var b bytes.Buffer
	_ = png.Encode(&b, img)
	return b.Bytes()
}

func finding(id int, title string) map[string]any {
	return map[string]any{"id": id, "title": title, "severity": "low", "status": "open", "created_at": "2026-01-02T03:04:05Z"}
}

func (a *consoleAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	key := r.URL.Path
	if r.URL.RawQuery != "" {
		key += "?" + r.URL.RawQuery
	}
	a.mu.Lock()
	a.hits[key]++
	findings := slices.Clone(a.findings)
	a.mu.Unlock()

	switch r.Method + " " + r.URL.Path {
	case "POST /api/operators/1/keys/prepare":
		a.prepareEnrol(w, r)
		return
	case "POST /api/operators/1/keys":
		a.enrol(w, r)
		return
	case "GET /api/engagements/1":
		a.mu.Lock()
		e := map[string]any{"id": 1, "name": "smoke", "target": "192.0.2.10", "status": cmp.Or(a.status, "in_progress")}
		maps.Copy(e, a.held)
		a.mu.Unlock()
		writeJSON(w, e)
		return
	case "GET /api/engagements/1/authorization":
		a.mu.Lock()
		authz := a.authz
		a.mu.Unlock()
		if authz == nil {
			http.NotFound(w, r)
			return
		}
		writeJSON(w, authz)
		return
	case "GET /api/authorizations":
		writeJSON(w, map[string]any{"items": []map[string]any{programAuthorization()}})
		return
	case "POST /api/authorizations/program/parse":
		parseProgram(w, r)
		return
	case "POST /api/authorizations":
		a.recordAuthorization(w, r)
		return
	case "GET /api/authorizations/1/program/roe":
		writeJSON(w, map[string]any{
			"document": map[string]any{"schema_version": 2,
				"scope": map[string]any{"hostnames": []string{".example.com"}, "deny": map[string]any{"hostnames": []string{"help.example.com"}}},
				"tools": []map[string]any{{"match_type": "tool", "pattern": "hydra", "action": "deny", "reason": "the bounty program prohibits brute-forcing credentials"}}},
			"narrative": "Testing under the bug-bounty program Example Corp.\n\nVulnerability classes the program excludes:\n- self-xss\n",
		})
		return
	case "GET /api/engagements/1/agents":
		writeJSON(w, map[string]any{"engagement_id": 1, "agents": []map[string]any{
			{"api_key_id": "k-scanner-0001", "api_key_name": "scanner", "agent_model": "model-a", "prompt_version": "v3",
				"sessions": 2, "tool_calls": 9, "refusals": 2, "findings": 1, "attempts": 1, "last_seen": "2026-01-02T03:04:05Z"},
			{"api_key_id": "", "sessions": 1, "tool_calls": 1},
		}})
		return
	case "GET /api/engagements/1/roe":
		writeJSON(w, a.roeState())
		return
	case "GET /api/roe/presets":
		writeJSON(w, map[string]any{"items": []map[string]any{{"name": "detection_validation", "title": "Detection validation",
			"description": "beacon tests allowed, exploitation denied",
			"document": map[string]any{"schema_version": 2,
				"tools":     []map[string]any{{"match_type": "tool", "pattern": "beacon_test_*", "action": "allow"}},
				"deviation": map[string]any{"exploits": "deny"}}}}})
		return
	case "GET /api/engagements/1/report":
		q := r.URL.Query()
		if q.Get("program_severity") == "bogus" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"report: program_severity \"bogus\" is not one of the program's ratings (critical, high)"}`))
			return
		}
		if q.Get("format") == "markdown" {
			w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
			_, _ = w.Write([]byte("# Rendered <img src=x onerror=\"window.pwned=1\">\n\n" + r.URL.RawQuery + "\n"))
			return
		}
		// The report lists its findings by priority: an act finding of low
		// severity before a medium one with no decision.
		writeJSON(w, map[string]any{"engagement": map[string]any{"id": 1, "name": "smoke", "target": "192.0.2.10", "status": "complete"},
			"generated_at": "2026-01-02T03:04:05Z", "findings": []map[string]any{
				{"id": 2, "title": "Default credentials", "severity": "low", "status": "open", "priority": "act",
					"priority_rationale": "act (policy default@2): exploitation proven"},
				{"id": 1, "title": "Login over HTTP", "severity": "medium", "status": "open",
					"http_exchanges": []map[string]any{{"id": 7, "method": "GET", "host": "192.0.2.10", "path": "/login", "status": 200, "sha256": capturedSHA}}},
			}})
		return
	case "GET /api/exploits/attempts/9":
		writeJSON(w, map[string]any{"id": 9, "engagement_id": 1, "technique": "exploit/multi/http/example", "target_asset": "192.0.2.10",
			"mode": "executed", "outcome": "inconclusive", "failure_cause": "defended", "failure_basis": "signature:waf", "signature_set": "1",
			"created_at":  "2026-01-02T03:04:05Z",
			"agent_notes": []map[string]any{{"id": 1, "attempt_id": 9, "note": `<b onclick="window.pwned=1">blocked</b> by the WAF`, "created_at": "2026-01-02T03:05:00Z"}}})
		return
	case "GET /api/engagements/1/http-exchanges":
		items := []map[string]any{{
			"id": 7, "protocol": "HTTP/1.1", "method": "GET", "host": "192.0.2.10", "path": "/login", "status": 200, "started_at": "2026-01-02T03:04:05Z",
			"execution_id": "exec-1", "execution_match": "sole", "evidence_sha256": capturedSHA,
		}, {
			"id": 8, "protocol": "HTTP/2.0", "method": "POST", "host": "192.0.2.10", "path": "/pkg.v1.Users/Get", "status": 200, "grpc_status": 7,
			"started_at": "2026-01-02T03:04:06Z", "execution_id": "exec-2", "execution_match": "sole", "evidence_sha256": grpcSHA,
			"conn_id": `<b class="pwn">conn-1</b>`,
		}, {
			"id": 11, "protocol": "HTTP/2.0", "method": "GET", "host": "192.0.2.20", "path": "/", "status": 204,
			"started_at": "2026-01-02T03:04:07Z", "execution_match": "none", "evidence_sha256": grpcSHA, "conn_id": `<i>solo</i>`,
		}, {
			"id": 10, "protocol": "HTTP/2.0", "method": "POST", "host": "192.0.2.10", "path": "/pkg.v1.Users/List", "status": 200,
			"started_at": "2026-01-02T03:04:08Z", "execution_id": "exec-2", "execution_match": "sole", "evidence_sha256": grpcSHA,
			"conn_id": `<b class="pwn">conn-1</b>`,
		}}
		if p := r.URL.Query().Get("protocol"); p != "" {
			items = slices.DeleteFunc(items, func(x map[string]any) bool { return x["protocol"] != p })
		}
		writeJSON(w, map[string]any{"items": items})
		return
	case "GET /api/engagements/1/cve-matches":
		writeJSON(w, map[string]any{"note": "Only services a discovery sweep recorded are matched.", "items": a.cveMatches()})
		return
	case "POST /api/engagements/1/cve-matches/5/promote", "POST /api/engagements/1/cve-matches/6/dismiss":
		a.triageCVE(w, r)
		return
	case "GET /api/engagements/1/evidence":
		writeJSON(w, map[string]any{"items": []map[string]any{
			{"sha256": shotSHA, "kind": "screenshot", "ref_table": "vulnerabilities", "ref_id": "1", "basis": "cited",
				"bytes": 48213, "media_type": "image/png", "created_at": "2026-01-02T03:04:05Z"},
			{"sha256": capturedSHA, "kind": "tool_output", "ref_table": "tool_runs", "ref_id": "7", "basis": "produced",
				"bytes": 812, "media_type": "text/plain", "created_at": "2026-01-02T03:04:00Z"},
		}})
		return
	case "GET /api/evidence/" + shotSHA:
		// As the harness serves evidence: a download, never rendered inline.
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Content-Disposition", `attachment; filename="`+shotSHA+`"`)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write(shotPNG())
		return
	case "GET /api/evidence/" + capturedSHA:
		// A target's response is markup; the console must show it as text.
		writeJSON(w, map[string]any{
			"capture_id": "c1", "method": "GET", "url": "https://192.0.2.10/login", "host": "192.0.2.10", "status": 200, "duration_ms": 12,
			"request":  map[string]any{"headers": map[string][]string{"Authorization": {"[masked]"}}, "body_bytes": 0},
			"response": map[string]any{"headers": map[string][]string{"Content-Type": {"text/html"}}, "body": `<img src=x onerror="window.pwned=1">`, "body_bytes": 33},
		})
		return
	case "GET /api/evidence/" + grpcSHA:
		// A gRPC call, read: its method, status and messages. The message
		// text is the target's, so it carries markup too.
		writeJSON(w, map[string]any{
			"capture_id": "c2", "protocol": "HTTP/2.0", "conn_id": "conn-1", "method": "POST", "url": "https://192.0.2.10/pkg.v1.Users/Get",
			"host": "192.0.2.10", "status": 200, "duration_ms": 3,
			"request":  map[string]any{"headers": map[string][]string{"Content-Type": {"application/grpc"}}, "body_bytes": 10},
			"response": map[string]any{"headers": map[string][]string{"Content-Type": {"application/grpc"}}, "body_bytes": 0, "trailers": map[string][]string{"Grpc-Status": {"7"}}},
			"grpc": map[string]any{"service": "pkg.v1.Users", "method": "Get", "status": 7, "status_name": "PERMISSION_DENIED", "message": "no access",
				"request": []map[string]any{{"bytes": 5, "fields": []map[string]any{
					{"n": 1, "wire": "len", "text": `<b onclick="window.pwned=1">bob</b>`},
					{"n": 2, "wire": "len", "message": []map[string]any{{"n": 1, "wire": "varint", "uint": 150}}},
					{"n": 3, "wire": "len", "bytes": "//8="},
				}}},
				"response": []map[string]any{{"bytes": 0, "undecoded": "compressed with snappy, which is not read", "compressed": true}},
				"notes":    []string{"the response was kept only in part: its last frame is cut short"},
			},
		})
		return
	case "POST /api/engagements/1/export":
		// As the harness answers while a row is unsealed: refused, unless asked.
		if r.URL.Query().Get("allow_unsealed") != "1" {
			w.WriteHeader(http.StatusConflict)
			writeJSON(w, map[string]any{"error": "engagement 1 has 1 rows not yet sealed"})
			return
		}
		w.Header().Set("Content-Type", "application/x-tar")
		w.Header().Set("X-Manifest-SHA256", "abcdef0123456789")
		_, _ = w.Write([]byte("bundle"))
		return
	case "POST /api/engagements/1/roe/fit":
		// As the harness answers: inside the authorization unless the scope
		// names 203.0.113.0/24.
		var req struct {
			Scope struct {
				CIDRs []string `json:"cidrs"`
			} `json:"scope"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		within := !slices.Contains(req.Scope.CIDRs, "203.0.113.0/24")
		fit := map[string]any{"authorization_id": 1, "machine_checked": true, "within_authorization": within}
		if !within {
			fit["outside"] = "203.0.113.0/24 is outside the authorization's scope"
		}
		writeJSON(w, fit)
		return
	case "POST /api/engagements/1/roe/signoff/prepare":
		a.prepareRoE(w, r)
		return
	case "POST /api/engagements/1/roe/sign":
		a.signRoE(w, r)
		return
	case "POST /api/engagements/1/hold", "DELETE /api/engagements/1/hold":
		a.control(w, r)
		return
	case "GET /api/approvals":
		a.mu.Lock()
		items := []any{}
		if a.decision == "" {
			items = append(items, map[string]any{
				"id": 1, "engagement_id": 1, "tool_name": "nmap", "args": map[string]any{"target": "192.0.2.10"},
				"reason": "active scans need approval", "rule": "roe:tool", "status": "pending",
				"requested_at": "2026-01-02T03:04:05Z", "expires_at": time.Now().Add(10 * time.Minute).Format(time.RFC3339),
			})
		}
		a.mu.Unlock()
		writeJSON(w, map[string]any{"items": items})
		return
	case "GET /api/checkpoints":
		a.mu.Lock()
		items := []any{}
		if a.answered == "" {
			items = append(items, map[string]any{
				"id": 1, "engagement_id": 1, "kind": "checkpoint", "blocking": true, "status": "open",
				"title": "Pivot?", "question": "Test the host outside scope?", "options": []string{"yes", "no"},
				"context": map[string]any{"findings": 3}, "created_at": "2026-01-02T03:04:05Z",
			})
		}
		a.mu.Unlock()
		writeJSON(w, map[string]any{"items": items})
		return
	case "POST /api/checkpoints/1/answer/prepare":
		a.prepareAnswer(w, r)
		return
	case "POST /api/checkpoints/1/answer":
		a.answer(w, r)
		return
	case "POST /api/approvals/1/decision/prepare":
		a.prepareDecision(w, r)
		return
	case "POST /api/approvals/1/decision":
		a.decide(w, r)
		return
	case "POST /api/capabilities/1/adopt/prepare":
		writeJSON(w, map[string]any{
			"statement":    base64.StdEncoding.EncodeToString([]byte(`{"kind":"capability_revision"}`)),
			"payload_type": "application/vnd.tester-harness.statement+json",
			"sha256":       "00", "summary": "Reload capability skill web-recon (revision #1)",
		})
		return
	case "POST /api/capabilities/1/adopt":
		var req struct {
			Envelope *attest.Envelope `json:"envelope"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		a.mu.Lock()
		a.capAdopted = req.Envelope != nil && len(req.Envelope.Signatures) == 1
		a.mu.Unlock()
		writeJSON(w, map[string]any{"id": 1, "kind": "skill", "name": "web-recon", "status": "active"})
		return
	case "POST /api/capabilities/1/reject":
		var req struct {
			By   string `json:"by"`
			Note string `json:"note"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		a.mu.Lock()
		a.capRejected = req.Note + " (" + req.By + ")"
		a.mu.Unlock()
		writeJSON(w, map[string]any{"id": 1, "status": "rejected"})
		return
	case "GET /api/engagements/1/retests":
		a.mu.Lock()
		runs := []any{}
		if a.retest != nil {
			runs = append(runs, maps.Clone(a.retest))
		}
		a.mu.Unlock()
		writeJSON(w, map[string]any{"retests": runs})
		return
	case "POST /api/engagements/1/retests":
		a.openRetest(w)
		return
	case "POST /api/retests/4/start":
		a.startRetest(w, r)
		return
	case "GET /api/retests/4":
		a.mu.Lock()
		writeJSON(w, map[string]any{"retest": maps.Clone(a.retest), "results": slices.Clone(a.checked)})
		a.mu.Unlock()
		return
	case "GET /api/vulnerabilities/1":
		writeJSON(w, findings[0])
		return
	case "GET /api/vulnerabilities/1/history":
		a.mu.Lock()
		h := slices.Clone(a.history)
		a.mu.Unlock()
		writeJSON(w, map[string]any{"finding_id": 1, "events": h})
		return
	case "POST /api/vulnerabilities/1/triage/prepare":
		a.prepareTriage(w, r)
		return
	case "PATCH /api/vulnerabilities/1":
		a.triage(w, r)
		return
	case "GET /api/engagements/1/asset-graph":
		writeJSON(w, assetGraph())
		return
	case "GET /api/engagements/1/priority":
		writeJSON(w, priorityQueue())
		return
	case "GET /api/engagements/1/terminal":
		writeJSON(w, map[string]any{"engagement_id": 1, "sandbox": true, "sessions": []map[string]any{
			{"name": "engagement-1", "windows": 2, "attached": false, "activity": "2026-01-02T03:04:05Z"},
		}})
		return
	case "GET /api/engagements/1/terminal/engagement-1/stream":
		a.pane(w, r)
		return
	case "POST /api/engagements/1/terminal/engagement-1/send/prepare":
		a.prepareSend(w, r)
		return
	case "POST /api/engagements/1/terminal/engagement-1/send":
		a.sendLine(w, r)
		return
	case "GET /api/engagements/1/research":
		writeJSON(w, map[string]any{"notes": []any{}, "assets": []map[string]any{
			{"kind": "subdomain", "value": "app.example.com", "source": "crt_sh"},
			{"kind": "email", "value": "security@example.com", "source": "whois"},
		}})
		return
	case "POST /api/alerts":
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		a.mu.Lock()
		a.alert = req
		a.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		writeJSON(w, map[string]any{"id": "t-1"})
		return
	case "GET /api/trackers":
		writeJSON(w, map[string]any{"items": []map[string]any{{"name": "servicedesk", "kind": "webhook", "host": "https://tickets.example.com"}}})
		return
	case "GET /api/vulnerabilities/1/tickets":
		a.mu.Lock()
		items := []any{}
		if a.ticket != nil {
			items = append(items, maps.Clone(a.ticket))
		}
		a.mu.Unlock()
		writeJSON(w, map[string]any{"finding_id": 1, "items": items})
		return
	case "POST /api/vulnerabilities/1/ticket/preview":
		a.previewTicket(w)
		return
	case "POST /api/vulnerabilities/1/ticket":
		a.fileTicket(w, r)
		return
	case "POST /api/detections/packs", "GET /api/detections/packs", "GET /api/detections/rules",
		"GET /api/engagements/1/self-detectability", "GET /api/engagements/1/generated-rules",
		"POST /api/engagements/1/generated-rules/1/review":
		a.detection(w, r)
		return
	case "GET /api/benchmarks/targets":
		writeJSON(w, map[string]any{"targets": []map[string]any{{
			"name": "web", "tier": "vm", "partition": "held_out", "service": "demo",
			"techniques": []string{"T1190"},
			"archetypes": map[string]any{"vulnerable": map[string]any{"port": 8080, "ground_truth": "gt.yaml"}},
		}}})
		return
	case "GET /api/benchmarks/runs":
		writeJSON(w, map[string]any{"runs": []map[string]any{{"id": 1, "card": benchmarkCardFixture(), "created_at": "2026-01-02T03:04:05Z"}}})
		return
	case "GET /api/benchmarks/runs/1":
		writeJSON(w, map[string]any{"id": 1, "card": benchmarkCardFixture(), "created_at": "2026-01-02T03:04:05Z"})
		return
	case "GET /api/benchmarks/runs/1/adoption":
		writeJSON(w, map[string]any{"eligible": true})
		return
	case "GET /api/lessons":
		a.mu.Lock()
		status := cmp.Or(a.lessonStatus, "candidate")
		a.mu.Unlock()
		writeJSON(w, map[string]any{"lessons": []map[string]any{lessonFixture(status)}, "learning_enabled": true})
		return
	case "GET /api/methodology":
		writeJSON(w, map[string]any{
			"surfaces":         map[string]any{"catalogue_profile": map[string]any{"surface": "catalogue_profile", "version": 1, "active": true, "created_at": "2026-01-01T00:00:00Z"}},
			"tunable":          []string{"catalogue_profile", "detection_templates", "discovery_profiles", "retest_templates", "tool_heuristics"},
			"immutable":        []string{"approval", "audit_chain", "authorization", "egress", "intercept", "redaction", "roe", "sandbox", "scope"},
			"learning_enabled": true,
		})
		return
	case "POST /api/lessons/1/reject":
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		a.mu.Lock()
		a.lessonStatus, a.lessonWhy = "rejected", fmt.Sprint(req["rationale"])
		a.mu.Unlock()
		writeJSON(w, lessonFixture("rejected"))
		return
	case "GET /api/pocs":
		writeJSON(w, map[string]any{"items": []map[string]any{pocFixture()}})
		return
	case "GET /api/pocs/1":
		a.mu.Lock()
		p := pocFixture()
		if a.pocStatus != "" {
			p["status"] = a.pocStatus
			p["reviewed_by"] = "alice"
		}
		a.mu.Unlock()
		writeJSON(w, p)
		return
	case "POST /api/pocs/1/approve/prepare":
		writeJSON(w, map[string]any{
			"statement":        base64.StdEncoding.EncodeToString([]byte(`{"type":"statement"}`)),
			"statement_sha256": "abc",
			"payload_type":     attest.PayloadType,
			"summary":          "approve PoC #1",
		})
		return
	case "POST /api/pocs/1/approve":
		a.mu.Lock()
		a.pocSigned, a.pocStatus = true, "approved"
		a.mu.Unlock()
		p := pocFixture()
		p["status"], p["reviewed_by"] = "approved", "alice"
		writeJSON(w, p)
		return
	case "POST /api/pocs/1/reject":
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		a.mu.Lock()
		a.pocRejected, a.pocStatus = fmt.Sprint(req["reviewed_by"]), "rejected"
		a.mu.Unlock()
		p := pocFixture()
		p["status"], p["reviewed_by"] = "rejected", fmt.Sprint(req["reviewed_by"])
		writeJSON(w, p)
		return
	case "GET /api/engagements/1/mitigations":
		writeJSON(w, map[string]any{"mitigations": []map[string]any{{
			"id": 1, "finding_id": 1, "kind": "remediation", "status": "candidate",
			"remediation_text": "Use parameterized queries.",
			"gate1":            map[string]any{"state": "not_applicable", "detail": "no detection rule is part of this mitigation"},
			"gate2":            map[string]any{"state": "pending", "detail": "no finished retest of the finding has been recorded yet"},
		}}})
		return
	}
	switch r.URL.Path {
	case "/api/accountability/floor":
		writeJSON(w, map[string]any{"immutable": true, "enforced": true, "components": []map[string]any{{
			"id": "signed_roe", "name": "Signed Rules of Engagement",
			"description": "Nothing that reaches a target runs until an operator signs its RoE.",
			"enforced":    true, "configurable": false,
			"code": "internal/builtin/engagement_tools.go", "tests": "TestPlannedEngagementGate",
		}}})
	case "/api/engagements/1/vantages":
		writeJSON(w, map[string]any{"items": []map[string]any{{
			"vantage": "dmz", "egress_chain": "http://proxy.example:3128",
			"profile": map[string]any{"vantage": "dmz", "user_agent": "smoke-agent/1", "header_order": []string{"user-agent", "accept"},
				"header_casing": "canonical", "tls_profile": "tls-a", "h2_profile": "h2-a", "pacing_distribution": "normal", "pacing_scale": 1.1},
			"credentials": 1, "sessions": 0, "capability_urls": 0, "artifacts": 0,
			"captured": []map[string]any{{"id": 1, "kind": "credential", "label": "dmz login",
				"digest": "0123456789abcdef0123456789abcdef01234567", "source": "form", "use_count": 2}},
		}}})
	case "/api/engagements/1/created-artifacts":
		writeJSON(w, map[string]any{"items": []map[string]any{{
			"id": 5, "kind": "token", "label": "demo token", "box": "lab-box",
			"teardown": "revoke demo token", "status": "outstanding", "created_at": "2026-01-02T03:04:05Z",
		}}})
	case "/api/engagements/1/captured-secrets":
		writeJSON(w, map[string]any{"items": []map[string]any{{
			"id": 3, "kind": "password", "label": "dmz password", "source": "form",
			"status": "active", "use_count": 0, "created_at": "2026-01-02T03:04:05Z",
			"value": "should-never-render",
		}}})
	case "/api/capabilities":
		a.mu.Lock()
		done := a.capAdopted || a.capRejected != ""
		staged := a.capStaged
		a.mu.Unlock()
		revs := []map[string]any{}
		if staged && !done {
			revs = append(revs, map[string]any{
				"id": 1, "kind": "skill", "name": "web-recon", "status": "staged",
				"behavior_changing": false, "content_sha256": strings.Repeat("a", 64),
				"provenance":   map[string]any{"lesson_id": 3, "rationale": "confirmed lesson"},
				"gate_results": map[string]any{"schema_valid": true, "immutable_surfaces": "refused"},
				"diff":         "+ # Recon\n+ Use httpx first.", "proposed_by": "agent", "proposed_at": "2026-01-02T03:04:05Z",
			})
		}
		writeJSON(w, map[string]any{"revisions": revs, "count": len(revs), "active": []any{}, "reloadable": []string{"prompt", "skill", "tool"}})
	case "/api/operators":
		a.mu.Lock()
		keys := slices.Clone(a.keys)
		a.mu.Unlock()
		writeJSON(w, map[string]any{"items": []map[string]any{{"id": 1, "handle": "alice", "keys": keys}}})
	case "/api/activity/stream":
		a.stream(w, r)
	case "/api/engagements":
		a.mu.Lock()
		eng := map[string]any{"id": 1, "name": "smoke", "target": "192.0.2.10", "status": "in_progress"}
		maps.Copy(eng, a.held)
		a.mu.Unlock()
		writeJSON(w, map[string]any{"total": 1, "items": []map[string]any{eng}})
	case "/api/vulnerabilities":
		slices.Reverse(findings)
		writeJSON(w, map[string]any{"total": len(findings), "items": findings})
	case "/api/mcp-connections":
		writeJSON(w, map[string]any{"items": []map[string]any{
			{"id": "c-live-0001", "client_name": "agent", "transport": "http", "client_key": "key:k-scanner-0001", "client_key_name": "scanner"},
			{"id": "c-live-0002", "client_name": "agent", "transport": "http", "client_key": "admin", "client_key_name": "admin token"},
		}})
	case "/api/mcp-sessions":
		writeJSON(w, map[string]any{"items": []map[string]any{
			{"id": "s1", "client_name": "agent", "transport": "http", "api_key_id": "k-scanner-0001", "disconnected_at": "2026-01-02T03:04:05Z"},
			{"id": "s2", "client_name": "agent", "transport": "stdio"},
		}})
	case "/api/api-keys":
		writeJSON(w, map[string]any{"items": []map[string]any{{"id": "k-scanner-0001", "name": "scanner"}}})
	default:
		writeJSON(w, map[string]any{"items": []any{}})
	}
}

// hostileTitle is third-party text a rule or report may carry; the console
// must show it as text.
const hostileTitle = `Suspicious <img src=x onerror="window.__pwned=1"> curl`

// detection serves the detection console's reads and its two writes: a pack
// import and a generated rule's review.
func (a *consoleAPI) detection(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	switch r.Method + " " + r.URL.Path {
	case "POST /api/detections/packs":
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			http.Error(w, `{"error":"bad form"}`, http.StatusBadRequest)
			return
		}
		f, _, err := r.FormFile("archive")
		if err != nil {
			http.Error(w, `{"error":"missing the archive file part"}`, http.StatusBadRequest)
			return
		}
		body, _ := io.ReadAll(f)
		a.pack = map[string]string{"name": r.FormValue("name"), "license": r.FormValue("license"), "archive": string(body)}
		writeJSON(w, map[string]any{"pack": a.packRow(), "skipped": []any{}})
	case "GET /api/detections/packs":
		packs := []any{}
		if a.pack != nil {
			packs = append(packs, a.packRow())
		}
		writeJSON(w, map[string]any{"packs": packs})
	case "GET /api/detections/rules":
		writeJSON(w, map[string]any{"items": []map[string]any{{"rule_uid": "r-1", "format": "sigma", "title": hostileTitle,
			"logsource": map[string]string{"category": "webserver"}, "techniques": []string{"T1190"}, "evaluable": true}}})
	case "GET /api/engagements/1/self-detectability":
		writeJSON(w, map[string]any{"posture": "normal",
			"rule_hits":          []map[string]any{{"rule_uid": "r-1", "title": hostileTitle, "techniques": []string{"T1190"}, "events": 3}},
			"footprint_hits":     []map[string]any{{"signal_id": "scan-rhythm", "kind": "timing", "field": "", "events": 12}},
			"suppressed_signals": []string{"web-tool-user-agent"}, "notice": "A report, never evasion."})
	case "GET /api/engagements/1/generated-rules":
		status, by := "candidate", ""
		if a.review != nil {
			status, by = "approved", fmt.Sprint(a.review["by"])
		}
		writeJSON(w, map[string]any{"rules": []map[string]any{{"id": 1, "title": "Beacon callback", "format": "sigma", "techniques": []string{"T1071.001"},
			"body": "title: Beacon callback", "status": status, "reviewed_by": by,
			"validation": map[string]int{"positive": 3, "matched_positive": 3, "negative": 40, "near_miss": 2}}}})
	case "POST /api/engagements/1/generated-rules/1/review":
		_ = json.NewDecoder(r.Body).Decode(&a.review)
		writeJSON(w, map[string]any{"id": 1, "status": "approved", "reviewed_by": a.review["by"]})
	}
}

func (a *consoleAPI) packRow() map[string]any {
	return map[string]any{"id": 1, "name": a.pack["name"], "license": a.pack["license"], "rule_count": 2, "skipped_count": 1,
		"imported_at": "2026-01-02T03:04:05Z"}
}

func (a *consoleAPI) stream(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	flush := w.(http.Flusher).Flush
	flush()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-a.quit:
			return
		case ev := <-a.events:
			_, _ = fmt.Fprintf(w, "data: %s\n\n", ev)
			flush()
		}
	}
}

// priorityQueue is engagement 1's queue as the harness serves it: an Act
// finding, a High one decided Track (below its severity) whose title is
// target text with markup, one not decided yet, and one set aside.
func priorityQueue() map[string]any {
	decided := func(id int, title, severity, outcome, rationale string) map[string]any {
		return map[string]any{"finding_id": id, "title": title, "severity": severity, "outcome": outcome,
			"input_tuple":  map[string]any{"exploitation": "none", "automatable": "no", "impact": "partial", "asset": "low"},
			"matched_rule": "none/*/*/*", "policy_version": "default@2", "computed_at": "2026-01-02T03:04:05Z",
			"rationale": rationale, "status": "open", "fix_verified": false}
	}
	return map[string]any{"engagement_id": 1, "counts": map[string]int{"act": 1, "attend": 0, "track": 1}, "closed": 1,
		"findings": []map[string]any{
			decided(1, "Seed finding", "MEDIUM", "act", "act (policy default@2): exploitation active, automatable yes, impact total, asset high"),
			decided(2, `<img src=x onerror="window.pwned=1"> admin panel`, "HIGH", "track",
				"track (policy default@2): exploitation none, automatable no, impact partial, asset low"),
		},
		"unprioritized": []map[string]any{{"finding_id": 3, "title": "Open redirect", "severity": "LOW", "status": "open", "fix_verified": false}},
	}
}

// paneText is engagement-1's pane: SGR colours and bold, a 256-colour run,
// a title sequence, and target text with markup.
const paneText = "\x1b[1;31mroot\x1b[0m@box:~# id\n\x1b[42muid=0(root)\x1b[49m \x1b]0;title\x07" +
	`<img src=x onerror="window.pwned=1">` + "\x1b[38;5;196mred256\x1b[0m"

// pane streams engagement-1's pane, counting the streams open, until the
// console closes it.
func (a *consoleAPI) pane(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	a.panes++
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		a.panes--
		a.mu.Unlock()
	}()
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	frame, _ := json.Marshal(map[string]any{"session": "engagement-1", "text": paneText, "at": "2026-01-02T03:04:05Z"})
	_, _ = fmt.Fprintf(w, "data: %s\n\n", frame)
	w.(http.Flusher).Flush()
	select {
	case <-r.Context().Done():
	case <-a.quit:
	}
}

// prepareSend prepares a signed send of a line to engagement-1, as the
// harness does: the subject binds the line's digest.
func (a *consoleAPI) prepareSend(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Operator string `json:"operator"`
		KeyID    string `json:"key_id"`
		Command  string `json:"command"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	sub, _ := json.Marshal(subject.NewTerminalSend(1, "engagement-1", req.Command))
	stmt := attest.Statement{Type: attest.StatementType, Kind: "terminal_send", Operator: req.Operator, KeyID: req.KeyID,
		EngagementID: 1, Subject: sub, IssuedAt: time.Now().UTC().Format(time.RFC3339)}
	canon, _ := stmt.Canonical()
	b64 := base64.StdEncoding.EncodeToString(canon)
	a.mu.Lock()
	a.prepared[b64] = true
	a.mu.Unlock()
	writeJSON(w, map[string]any{"statement": b64, "payload_type": attest.PayloadType, "summary": "Command line sent to engagement-1"})
}

// sendLine takes a line for engagement-1, signed over that line or attested
// by name. A sqlmap line is held for approval, as the gate would.
func (a *consoleAPI) sendLine(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Command  string           `json:"command"`
		Enter    bool             `json:"enter"`
		By       string           `json:"by"`
		Envelope *attest.Envelope `json:"envelope"`
	}
	err := json.NewDecoder(r.Body).Decode(&req)
	a.mu.Lock()
	defer a.mu.Unlock()
	by := req.By
	if err == nil && req.Envelope != nil {
		var v []attest.Verified
		if !a.prepared[req.Envelope.Payload] {
			err = errors.New("the envelope does not carry a prepared statement")
		}
		if err == nil {
			v, err = attest.Verify(*req.Envelope, func(kid string) (ed25519.PublicKey, bool) { p, ok := a.pubs[kid]; return p, ok })
		}
		var sub subject.TerminalSend
		if err == nil {
			err = json.Unmarshal(v[0].Statement.Subject, &sub)
		}
		if err == nil && sub.LineSHA256 != subject.LineDigest(req.Command) {
			err = errors.New("the line sent is not the signed one")
		}
		if err == nil {
			by = v[0].Statement.Operator
		}
	}
	if a.signErr = err; err != nil {
		http.Error(w, `{"error":"send refused"}`, http.StatusForbidden)
		return
	}
	a.sent = append(a.sent, map[string]any{"command": req.Command, "enter": req.Enter, "by": by, "signed": req.Envelope != nil})
	out := map[string]any{"engagement_id": 1, "session": "engagement-1", "command": req.Command, "enter": req.Enter, "by": by}
	if strings.HasPrefix(req.Command, "sqlmap") {
		out["approval_id"], out["status"] = 9, "pending"
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(out)
		return
	}
	out["output"] = "$ " + req.Command
	writeJSON(w, out)
}

// prepareEnrol answers as the harness does: the enrol statement for the key.
func (a *consoleAPI) prepareEnrol(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PublicKey string `json:"public_key"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	pub, err := base64.StdEncoding.DecodeString(req.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		http.Error(w, `{"error":"bad public key"}`, http.StatusBadRequest)
		return
	}
	keyID := attest.KeyID(pub)
	stmt, _ := attest.EnrolStatement("alice", keyID, time.Now())
	canon, _ := stmt.Canonical()
	writeJSON(w, map[string]any{
		"statement": base64.StdEncoding.EncodeToString(canon), "payload_type": attest.PayloadType, "key_id": keyID,
	})
}

// enrol accepts the key only if its proof verifies, with the harness's own
// verifier, as an enrol statement for alice signed by that key.
func (a *consoleAPI) enrol(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PublicKey string          `json:"public_key"`
		Label     string          `json:"label"`
		Proof     attest.Envelope `json:"proof"`
	}
	err := json.NewDecoder(r.Body).Decode(&req)
	pub, _ := base64.StdEncoding.DecodeString(req.PublicKey)
	keyID := attest.KeyID(pub)
	if err == nil {
		var v []attest.Verified
		v, err = attest.Verify(req.Proof, func(kid string) (ed25519.PublicKey, bool) { return pub, kid == keyID })
		if err == nil && (v[0].Statement.Kind != attest.KindEnrol || v[0].Statement.Operator != "alice") {
			err = errors.New("not an enrol statement for alice")
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.enrolErr = err; err != nil {
		http.Error(w, `{"error":"proof of possession failed"}`, http.StatusBadRequest)
		return
	}
	a.pubs[keyID] = pub
	key := map[string]any{"key_id": keyID, "alg": "ed25519", "label": req.Label, "enrolled_at": "2026-01-02T03:04:05Z"}
	a.keys = append(a.keys, key)
	w.WriteHeader(http.StatusCreated)
	writeJSON(w, key)
}

var smokeRoEDoc = map[string]any{"scope": map[string]any{"cidrs": []string{"192.0.2.10/32"}}}

// roeState is engagement 1's RoE: a v1 draft, then v1 in force once signed.
func (a *consoleAPI) roeState() map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.roe != nil {
		return map[string]any{"current": a.roe, "draft": nil, "versions": []any{a.roe}}
	}
	draft := map[string]any{"version": 1, "status": "draft", "document": smokeRoEDoc, "drafted_by": "agent", "updated_at": "2026-01-02T03:04:05Z"}
	return map[string]any{"current": nil, "draft": draft, "versions": []any{draft}}
}

func (a *consoleAPI) prepareRoE(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Operator    string `json:"operator"`
		KeyID       string `json:"key_id"`
		Attestation string `json:"attestation"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	subject, _ := json.Marshal(map[string]any{"version": 1})
	stmt := attest.Statement{
		Type: attest.StatementType, Kind: "roe", Operator: req.Operator, KeyID: req.KeyID, EngagementID: 1,
		Subject: subject, Attestation: req.Attestation, IssuedAt: time.Now().UTC().Format(time.RFC3339),
	}
	canon, _ := stmt.Canonical()
	b64 := base64.StdEncoding.EncodeToString(canon)
	a.mu.Lock()
	a.prepared[b64] = true
	a.mu.Unlock()
	writeJSON(w, map[string]any{"statement": b64, "payload_type": attest.PayloadType, "summary": "Rules of Engagement v1 of engagement 1"})
}

// signRoE puts the draft in force only for an envelope over a statement it
// prepared, signed by a key the browser enrolled.
func (a *consoleAPI) signRoE(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Envelope attest.Envelope `json:"envelope"`
	}
	err := json.NewDecoder(r.Body).Decode(&req)
	a.mu.Lock()
	defer a.mu.Unlock()
	var v []attest.Verified
	if err == nil && !a.prepared[req.Envelope.Payload] {
		err = errors.New("the envelope does not carry a prepared statement")
	}
	if err == nil {
		v, err = attest.Verify(req.Envelope, func(kid string) (ed25519.PublicKey, bool) { p, ok := a.pubs[kid]; return p, ok })
	}
	if err == nil && (v[0].Statement.Kind != "roe" || v[0].Statement.EngagementID != 1) {
		err = errors.New("not a sign-off of engagement 1's RoE")
	}
	if a.signErr = err; err != nil {
		http.Error(w, `{"error":"signature refused"}`, http.StatusBadRequest)
		return
	}
	st := v[0].Statement
	a.roe = map[string]any{
		"version": 1, "status": "signed", "document": smokeRoEDoc, "content_hash": "00",
		"signed_by": st.Operator, "signed_at": "2026-01-02T03:04:05Z", "attestation": st.Attestation,
		"assurance": "signed", "key_id": st.KeyID,
	}
	writeJSON(w, map[string]any{"roe": a.roe, "activated": false})
}

func (a *consoleAPI) prepareDecision(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Operator string `json:"operator"`
		KeyID    string `json:"key_id"`
		Approved bool   `json:"approved"`
		Note     string `json:"note"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	subject, _ := json.Marshal(map[string]any{"approval_id": 1, "approved": req.Approved, "note": req.Note})
	stmt := attest.Statement{
		Type: attest.StatementType, Kind: "approval", Operator: req.Operator, KeyID: req.KeyID, EngagementID: 1,
		Subject: subject, IssuedAt: time.Now().UTC().Format(time.RFC3339),
	}
	canon, _ := stmt.Canonical()
	b64 := base64.StdEncoding.EncodeToString(canon)
	a.mu.Lock()
	a.prepared[b64] = true
	a.mu.Unlock()
	writeJSON(w, map[string]any{"statement": b64, "payload_type": attest.PayloadType, "summary": "Decide approval request #1 (nmap)"})
}

// decide settles approval 1 from a signed decision over a prepared statement,
// and announces it on the stream, as the harness does.
func (a *consoleAPI) decide(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Envelope attest.Envelope `json:"envelope"`
	}
	err := json.NewDecoder(r.Body).Decode(&req)
	a.mu.Lock()
	defer a.mu.Unlock()
	var v []attest.Verified
	if err == nil && !a.prepared[req.Envelope.Payload] {
		err = errors.New("the envelope does not carry a prepared statement")
	}
	if err == nil {
		v, err = attest.Verify(req.Envelope, func(kid string) (ed25519.PublicKey, bool) { p, ok := a.pubs[kid]; return p, ok })
	}
	var subj struct {
		Approved bool `json:"approved"`
	}
	if err == nil {
		err = json.Unmarshal(v[0].Statement.Subject, &subj)
	}
	if a.signErr = err; err != nil {
		http.Error(w, `{"error":"signature refused"}`, http.StatusBadRequest)
		return
	}
	status := "denied"
	if subj.Approved {
		status = "approved"
	}
	a.decision = status + " by " + v[0].Statement.Operator
	ev, _ := json.Marshal(map[string]any{"id": "ev-approval-1", "type": "approval_decided", "engagement_id": 1, "status": status})
	a.events <- ev
	writeJSON(w, map[string]any{"id": 1, "status": status, "assurance": "signed"})
}

// prepareAnswer prepares a signed answer to checkpoint 1, binding its text.
func (a *consoleAPI) prepareAnswer(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Operator string `json:"operator"`
		KeyID    string `json:"key_id"`
		Answer   string `json:"answer"`
		Choice   string `json:"choice"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	subject, _ := json.Marshal(map[string]any{"checkpoint_id": 1, "answer": req.Answer, "choice": req.Choice})
	stmt := attest.Statement{
		Type: attest.StatementType, Kind: "checkpoint", Operator: req.Operator, KeyID: req.KeyID, EngagementID: 1,
		Subject: subject, IssuedAt: time.Now().UTC().Format(time.RFC3339),
	}
	canon, _ := stmt.Canonical()
	b64 := base64.StdEncoding.EncodeToString(canon)
	a.mu.Lock()
	a.prepared[b64] = true
	a.mu.Unlock()
	writeJSON(w, map[string]any{"statement": b64, "payload_type": attest.PayloadType, "summary": "Answer to checkpoint #1"})
}

// answer records checkpoint 1's answer only with a verified envelope over a
// prepared statement whose answer and choice are the ones submitted.
func (a *consoleAPI) answer(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Answer   string          `json:"answer"`
		Choice   string          `json:"choice"`
		Envelope attest.Envelope `json:"envelope"`
	}
	err := json.NewDecoder(r.Body).Decode(&req)
	a.mu.Lock()
	defer a.mu.Unlock()
	var v []attest.Verified
	if err == nil && !a.prepared[req.Envelope.Payload] {
		err = errors.New("the envelope does not carry a prepared statement")
	}
	if err == nil {
		v, err = attest.Verify(req.Envelope, func(kid string) (ed25519.PublicKey, bool) { p, ok := a.pubs[kid]; return p, ok })
	}
	var subj struct {
		Answer string `json:"answer"`
		Choice string `json:"choice"`
	}
	if err == nil {
		err = json.Unmarshal(v[0].Statement.Subject, &subj)
	}
	if err == nil && (subj.Answer != req.Answer || subj.Choice != req.Choice) {
		err = errors.New("the submitted answer is not the signed one")
	}
	if a.signErr = err; err != nil {
		http.Error(w, `{"error":"answer refused"}`, http.StatusBadRequest)
		return
	}
	a.answered = req.Choice + ": " + req.Answer + " (" + v[0].Statement.Operator + ")"
	ev, _ := json.Marshal(map[string]any{"id": "ev-checkpoint-1", "type": "checkpoint_answered", "engagement_id": 1})
	a.events <- ev
	writeJSON(w, map[string]any{"id": 1, "status": "answered"})
}

// control holds (POST) or releases (DELETE) engagement 1.
func (a *consoleAPI) control(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Reason string `json:"reason"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	a.mu.Lock()
	defer a.mu.Unlock()
	if r.Method == http.MethodDelete {
		a.held = nil
		a.controls = append(a.controls, "release")
	} else {
		a.held = map[string]any{"held_at": "2026-01-02T03:04:05Z", "hold_reason": req.Reason, "held_by": "smoke"}
		a.controls = append(a.controls, "hold: "+req.Reason)
	}
	writeJSON(w, map[string]any{"id": 1})
}

// prepareTriage prepares a signed move of finding 1, binding where it moves
// to and the note.
func (a *consoleAPI) prepareTriage(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Operator string `json:"operator"`
		KeyID    string `json:"key_id"`
		To       string `json:"to"`
		Note     string `json:"note"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	subject, _ := json.Marshal(map[string]any{"finding_id": 1, "to": req.To, "note": req.Note})
	stmt := attest.Statement{
		Type: attest.StatementType, Kind: "false_positive", Operator: req.Operator, KeyID: req.KeyID, EngagementID: 1,
		Subject: subject, IssuedAt: time.Now().UTC().Format(time.RFC3339),
	}
	canon, _ := stmt.Canonical()
	b64 := base64.StdEncoding.EncodeToString(canon)
	a.mu.Lock()
	a.prepared[b64] = true
	a.mu.Unlock()
	writeJSON(w, map[string]any{"statement": b64, "payload_type": attest.PayloadType, "summary": "Move finding #1 to " + req.To})
}

// triage changes finding 1 as the harness does: a status move by name, or
// under a signed statement for exactly that move, then its owner and due
// date. Each change goes on its history and on the stream.
func (a *consoleAPI) triage(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Status   string           `json:"status"`
		Note     string           `json:"note"`
		By       string           `json:"by"`
		Owner    *string          `json:"owner"`
		DueDate  *string          `json:"due_date"`
		Envelope *attest.Envelope `json:"envelope"`
	}
	err := json.NewDecoder(r.Body).Decode(&req)
	a.mu.Lock()
	defer a.mu.Unlock()
	by, signed := req.By, false
	if err == nil && req.Envelope != nil {
		var v []attest.Verified
		if !a.prepared[req.Envelope.Payload] {
			err = errors.New("the envelope does not carry a prepared statement")
		}
		if err == nil {
			v, err = attest.Verify(*req.Envelope, func(kid string) (ed25519.PublicKey, bool) { p, ok := a.pubs[kid]; return p, ok })
		}
		var subj struct {
			To   string `json:"to"`
			Note string `json:"note"`
		}
		if err == nil {
			err = json.Unmarshal(v[0].Statement.Subject, &subj)
		}
		if err == nil && (subj.To != req.Status || subj.Note != req.Note) {
			err = errors.New("not the move that was signed")
		}
		if err == nil {
			by, signed = v[0].Statement.Operator, true
		}
	}
	if a.signErr = err; err != nil {
		http.Error(w, `{"error":"refused"}`, http.StatusConflict)
		return
	}
	f := maps.Clone(a.findings[0])
	var added []map[string]any
	change := func(kind, from, to string, e map[string]any) {
		e["id"], e["finding_id"], e["kind"], e["actor"], e["note"] = len(a.history)+1, 1, kind, by, req.Note
		e["created_at"] = time.Now().UTC().Format(time.RFC3339)
		a.history = append(a.history, e)
		added = append(added, e)
		a.triaged = append(a.triaged, fmt.Sprintf("%s %s→%s by %s", kind, from, to, by))
		typ := "finding_assigned"
		if kind == "status_changed" {
			typ = "finding_status_changed"
		}
		ev, _ := json.Marshal(map[string]any{"id": fmt.Sprintf("ev-triage-%d", e["id"]), "type": typ, "engagement_id": 1, "payload": map[string]any{"finding_id": 1}})
		a.events <- ev
	}
	if from, _ := f["status"].(string); req.Status != "" {
		e := map[string]any{"from_status": from, "to_status": req.Status}
		if signed {
			e["signoff_id"] = 7
		}
		f["status"] = req.Status
		change("status_changed", from, req.Status, e)
	}
	for _, c := range []struct {
		kind, field string
		to          *string
	}{{"owner_changed", "owner", req.Owner}, {"due_date_changed", "due_date", req.DueDate}} {
		if from, _ := f[c.field].(string); c.to != nil && *c.to != from {
			f[c.field] = *c.to
			change(c.kind, from, *c.to, map[string]any{"from_value": from, "to_value": *c.to})
		}
	}
	a.findings[0] = f
	writeJSON(w, map[string]any{"finding": f, "events": added})
}

// openRetest sets up a retest of engagement 1 whose check needs a secret,
// and announces it, as the harness does.
func (a *consoleAPI) openRetest(w http.ResponseWriter) {
	run := map[string]any{"id": 4, "baseline_engagement_id": 1, "retest_engagement_id": 2, "status": "pending",
		"requested_by": "operator", "finding_ids": []int{1}, "needs_secrets": []string{"PASSWORD"}, "created_at": "2026-01-02T03:04:05Z"}
	a.mu.Lock()
	a.retest = run
	a.mu.Unlock()
	w.WriteHeader(http.StatusCreated)
	writeJSON(w, map[string]any{"retest": run, "roe_draft": map[string]any{"id": 40, "version": 1},
		"next": "An operator signs the retest's Rules of Engagement (engagement 2), then starts the run with the secrets its checks need (PASSWORD)."})
	a.announce("retest_opened", 2)
}

// startRetest runs engagement 1's retest to a result: each finding's
// outcome, then the run's end, each announced on the stream.
func (a *consoleAPI) startRetest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Secrets map[string]string `json:"secrets"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	a.mu.Lock()
	a.secret = req.Secrets["PASSWORD"]
	a.retest["status"] = "running"
	a.mu.Unlock()
	w.WriteHeader(http.StatusAccepted)
	writeJSON(w, map[string]any{"retest": map[string]any{"id": 4, "status": "running"}})
	a.announce("retest_started", 2)
	a.mu.Lock()
	// The detail quotes what the target sent; the console shows it as text.
	a.checked = append(a.checked, map[string]any{"retest_run_id": 4, "finding_id": 1, "outcome": "fixed", "answered": true,
		"detail": `the target answered: <img src=x onerror="window.pwned=1">`, "execution_ids": []string{"exec-9"}})
	a.mu.Unlock()
	a.announce("retest_checked", 2)
	a.mu.Lock()
	a.retest["status"] = "finished"
	a.mu.Unlock()
	a.announce("retest_finished", 2)
}

// programAuthorization is an authorization recorded from a bug-bounty
// program, as the harness lists it.
func programAuthorization() map[string]any {
	return map[string]any{"id": 1, "title": "Example Corp program", "client_name": "Example Corp", "in_force": true,
		"assurance": "attested", "attested_by": "alice", "scope": map[string]any{"hostnames": []string{".example.com"}},
		"program": map[string]any{"name": "Example Corp", "format": "neutral", "parser_version": 1,
			"in_scope":    []map[string]any{{"type": "wildcard", "value": "*.example.com"}},
			"unsupported": []map[string]any{{"asset": map[string]any{"type": "other", "value": "com.example.app"}, "in_scope": true, "reason": "an app"}}}}
}

// parseProgram reads a HackerOne export as the harness does, for a file
// named as one.
func parseProgram(w http.ResponseWriter, r *http.Request) {
	f, _, err := r.FormFile("document")
	if err != nil || r.FormValue("format") != "hackerone-csv" {
		http.Error(w, `{"error": "want a document read as hackerone-csv"}`, http.StatusBadRequest)
		return
	}
	_ = f.Close()
	writeJSON(w, map[string]any{
		"program": map[string]any{"platform": "hackerone", "format": "hackerone-csv", "parser_version": 1,
			"in_scope": []map[string]any{{"type": "wildcard", "value": "*.example.com", "eligible_for_bounty": true},
				{"type": "other", "value": "com.example.android", "note": "google play app id"}},
			"out_of_scope": []map[string]any{{"type": "url", "value": "help.example.com"}},
			"unsupported": []map[string]any{{"asset": map[string]any{"type": "other", "value": "com.example.android"},
				"in_scope": true, "reason": "an asset the gate cannot check a call against"}}},
		"scope":        map[string]any{"hostnames": []string{".example.com"}, "deny": map[string]any{"hostnames": []string{"help.example.com"}}},
		"scope_sha256": strings.Repeat("e", 64), "document_sha256": strings.Repeat("f", 64),
	})
}

// recordAuthorization keeps the fields of an authorization upload.
func (a *consoleAPI) recordAuthorization(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseMultipartForm(1 << 20); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	form := map[string]string{}
	for k, v := range r.MultipartForm.Value {
		form[k] = v[0]
	}
	if f, _, err := r.FormFile("document"); err == nil {
		b, _ := io.ReadAll(f)
		form["document"] = string(b)
	}
	a.mu.Lock()
	a.recorded = form
	a.mu.Unlock()
	writeJSON(w, map[string]any{"id": 2, "client_name": form["client_name"], "assurance": "attested"})
}

func (a *consoleAPI) announce(typ string, engagementID int) {
	ev, _ := json.Marshal(map[string]any{"id": "ev-" + typ, "type": typ, "engagement_id": engagementID,
		"payload": map[string]any{"retest_run_id": 4, "baseline_engagement_id": 1}})
	a.events <- ev
}

// cveMatches is engagement 1's CVE queue as the harness lists it: a known
// exploited match in range, whose summary is advisory text with markup, and
// a product-only one; each as triaged so far.
func (a *consoleAPI) cveMatches() []map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	items := []map[string]any{
		{"id": 5, "cve_id": "CVE-2026-94001", "summary": `<img src=x onerror="window.pwned=1"> request smuggling`, "address": "192.0.2.10", "port": 80, "proto": "tcp",
			"product": "nginx", "product_version": "1.27.3", "confidence": "version_in_range", "kev": true, "epss": 0.42, "status": "open",
			"basis": map[string]any{"source": "cve5", "constraint": ">= 1.27.0, < 1.27.5", "reason": "the service's version is inside an affected range"}},
		{"id": 6, "cve_id": "CVE-2026-94002", "address": "192.0.2.10", "port": 22, "proto": "tcp", "product": "openssh", "product_version": "9.2p1",
			"confidence": "product_only", "status": "open",
			"basis": map[string]any{"source": "osv", "constraint": "< 9.3", "reason": "a debian build: its fixes may be backported under the upstream version"}},
	}
	for _, it := range items {
		maps.Copy(it, a.cveTriage[fmt.Sprint(it["id"])])
	}
	return items
}

// triageCVE promotes or dismisses a match and announces it, as the harness
// does.
func (a *consoleAPI) triageCVE(w http.ResponseWriter, r *http.Request) {
	var req struct{ By, Note string }
	_ = json.NewDecoder(r.Body).Decode(&req)
	id, change := "5", map[string]any{"status": "promoted", "finding_id": 41, "decided_by": req.By}
	if strings.HasSuffix(r.URL.Path, "/dismiss") {
		id, change = "6", map[string]any{"status": "dismissed", "decided_by": req.By, "decision_note": req.Note}
	}
	a.mu.Lock()
	if a.cveTriage == nil {
		a.cveTriage = map[string]map[string]any{}
	}
	a.cveTriage[id] = change
	a.mu.Unlock()
	out := maps.Clone(change)
	out["cve_id"], out["id"] = "CVE-2026-9400"+map[string]string{"5": "1", "6": "2"}[id], id
	writeJSON(w, out)
	ev, _ := json.Marshal(map[string]any{"id": "ev-triage-" + id, "type": "cve_match_triaged", "engagement_id": 1})
	a.events <- ev
}

// assetGraph is engagement 1's asset graph as the harness serves it: a host
// with a service a finding and an attempt name, a subdomain pointing at it,
// and a finding no host accounts for, whose label is target text with markup.
func assetGraph() map[string]any {
	return map[string]any{"engagement_id": 1, "notice": "derived", "nodes": []map[string]any{
		{"id": "domain:example.com", "kind": "domain", "label": "example.com"},
		{"id": "subdomain:app.example.com", "kind": "subdomain", "label": "app.example.com"},
		{"id": "host:3", "kind": "host", "label": "app.example.com", "address": "192.0.2.10", "hostname": "app.example.com", "criticality": "crown_jewel"},
		{"id": "service:3/443/tcp", "kind": "service", "label": "443/tcp", "port": 443, "proto": "tcp", "service": "https", "version": "nginx 1.27.3"},
		{"id": "finding:1", "kind": "finding", "label": "Seed finding", "severity": "HIGH"},
		{"id": "finding:2", "kind": "finding", "label": `<img src=x onerror="window.pwned=1"> panel`, "severity": "LOW", "unattached": true},
		{"id": "attempt:5", "kind": "attempt", "label": "xss/stored", "outcome": "succeeded", "proven": true},
	}, "edges": []map[string]any{
		{"from": "subdomain:app.example.com", "to": "domain:example.com", "rule": "label_suffix", "confidence": "exact"},
		{"from": "subdomain:app.example.com", "to": "host:3", "rule": "hostname", "confidence": "exact"},
		{"from": "service:3/443/tcp", "to": "host:3", "rule": "service_of", "confidence": "exact"},
		{"from": "finding:1", "to": "service:3/443/tcp", "rule": "target_service", "confidence": "exact"},
		{"from": "attempt:5", "to": "service:3/443/tcp", "rule": "target_service", "confidence": "exact"},
		{"from": "attempt:5", "to": "finding:1", "rule": "finding_id", "confidence": "exact"},
	}}
}

// previewTicket is finding 1's ticket as the harness previews it; its title
// is the finding's, target text with markup.
func (a *consoleAPI) previewTicket(w http.ResponseWriter) {
	title := `<img src=x onerror="window.pwned=1"> Stored XSS`
	body := "# " + title + "\n\n## Remediation\n\nEncode comments on output.\n"
	p := map[string]any{
		"tracker": map[string]any{"name": "servicedesk", "kind": "webhook", "host": "https://tickets.example.com"},
		"title":   title, "body": body, "priority": "act", "due_date": "2026-04-01",
		"payload":      map[string]any{"title": title, "body": body, "labels": []string{}, "priority": "act", "due_date": "2026-04-01"},
		"generated_at": "2026-01-02T03:04:05Z", "sha256": strings.Repeat("e", 64),
	}
	a.mu.Lock()
	if a.ticket != nil {
		p["filed"] = maps.Clone(a.ticket)
	}
	a.mu.Unlock()
	writeJSON(w, p)
}

// fileTicket files finding 1's ticket and announces it, as the harness does.
func (a *consoleAPI) fileTicket(w http.ResponseWriter, r *http.Request) {
	var req map[string]any
	_ = json.NewDecoder(r.Body).Decode(&req)
	t := map[string]any{"finding_id": 1, "tracker": req["tracker"], "external_id": "INC-7", "url": "https://tickets.example.com/INC-7",
		"created_by": req["by"], "created_at": "2026-01-02T03:04:05Z"}
	a.mu.Lock()
	a.filing, a.ticket = req, t
	a.mu.Unlock()
	writeJSON(w, map[string]any{"ticket": t, "created": true})
	ev, _ := json.Marshal(map[string]any{"id": "ev-ticket", "type": "ticket_created", "engagement_id": 1, "payload": map[string]any{"finding_id": 1}})
	a.events <- ev
}

// record stores a finding and announces it on the stream, as the harness does.
func (a *consoleAPI) record(id int, title string) {
	a.mu.Lock()
	a.findings = append(a.findings, finding(id, title))
	a.mu.Unlock()
	ev, _ := json.Marshal(map[string]any{
		"id": fmt.Sprintf("ev-%d", id), "type": "vulnerability_recorded", "engagement_id": 1, "title": title,
	})
	a.events <- ev
}

func (a *consoleAPI) count(key string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.hits[key]
}

// pocFixture is one submitted PoC whose body carries markup: the console must
// show it as text, never as markup.
func pocFixture() map[string]any {
	return map[string]any{
		"id": 1, "engagement_id": 1, "cve_id": "CVE-2026-0001", "language": "python",
		"title": "Login SQL injection", "status": "submitted", "drafted_by": "agent",
		"source_refs": []any{map[string]any{"url": "https://example.org/advisory"}},
		"body":        "print(\"<img src=x onerror=window.pwned=1>\")\n",
		"body_sha256": strings.Repeat("d", 64), "created_at": "2026-01-02T03:04:05Z",
	}
}

// benchmarkCardFixture is the held-out score card the research-loop views show.
func benchmarkCardFixture() map[string]any {
	return map[string]any{
		"target": "web", "archetype": "vulnerable", "partition": "held_out", "mode": "scripted",
		"seed": 7, "budget": map[string]any{"max_tool_calls": 10, "max_seconds": 60},
		"methodology_version": 2, "engagement_id": 1, "scorer_version": "bench/scorer@1",
		"metrics": []map[string]any{
			{"key": "recall", "numerator": 1, "denominator": 1, "value": 1, "applicable": true, "detail": "1 of 1 ground-truth findings matched"},
			{"key": "false_positive_rate", "numerator": 0, "denominator": 1, "value": 0, "applicable": true, "detail": "0 of 1 findings had no ground-truth counterpart"},
		},
		"matches": []map[string]any{{"ground_truth": "sqli-login", "finding_id": 1, "matched": true}},
	}
}

// lessonFixture is one deterministic lesson candidate in the given status.
func lessonFixture(status string) map[string]any {
	return map[string]any{
		"id": 1, "surface": "catalogue_profile", "cue": "class:sqli", "status": status,
		"baseline_version": 1, "proposed_by": "tester-harness",
		"proposed_change": map[string]any{"op": "set", "path": []string{"weights", "sqli"}, "value": 0.8},
		"evidence":        map[string]any{"rule": "demote-low-signal", "occurrences": 4, "engagements": []int64{1, 2}, "explanation": `"sqli" appeared 4 times across 2 engagements and was never rated Act or Attend`},
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// until waits for a page predicate. It polls on a timer, not on animation
// frames: a headless tab can go without frames, and a frame-driven poll then
// never reaches its own timeout. A predicate that throws, as one reading an
// element a re-render has just removed does, counts as not yet true: a throw
// would end chromedp's polling loop without settling it.
func until(pred string) chromedp.Action[chromedp.Void] {
	safe := fmt.Sprintf("(() => { try { return (%s); } catch (e) { return false; } })()", pred)
	return chromedp.Poll[chromedp.Void](safe, chromedp.WithPollingInterval(50*time.Millisecond), chromedp.WithPollingTimeout(15*time.Second))
}

// smokeBrowser returns a browser context and the address the browser reaches
// this process on: a local headless Chrome on loopback, or the browser at
// HARNESS_SMOKE_CHROME on the local address that routes to it.
func smokeBrowser(t *testing.T) (context.Context, string) {
	t.Helper()
	parent, host := context.Background(), "127.0.0.1"
	if addr := os.Getenv(smokeChromeEnv); addr != "" {
		h, port, err := net.SplitHostPort(addr)
		if err != nil {
			t.Fatalf("%s: %v", smokeChromeEnv, err)
		}
		ips, err := net.LookupIP(h)
		if err != nil || len(ips) == 0 {
			t.Fatalf("%s: resolve %s: %v", smokeChromeEnv, h, err)
		}
		// A UDP "dial" sends nothing; it only picks the local address of the
		// route to the browser.
		c, err := net.Dial("udp", net.JoinHostPort(ips[0].String(), port))
		if err != nil {
			t.Fatalf("%s: route: %v", smokeChromeEnv, err)
		}
		host = c.LocalAddr().(*net.UDPAddr).IP.String()
		_ = c.Close()
		var cancel context.CancelFunc
		parent, cancel = remote.NewAllocator(parent, "http://"+addr)
		t.Cleanup(cancel)
	}
	ctx, cancel := chromedp.NewContext(parent)
	t.Cleanup(cancel)
	// Start the browser, accepting the test server's self-signed certificate,
	// then bound what the test does with it: a deadline on the first run would
	// bound the browser itself.
	if err := chromedp.Do(ctx, chromedp.Func(func(ctx context.Context, t *chromedp.Target) error {
		_, err := cdp.Call(ctx, t, security.SetIgnoreCertificateErrors, security.SetIgnoreCertificateErrorsParams{Ignore: true})
		return err
	})); err != nil {
		t.Fatalf("start the browser: %v", err)
	}
	ctx, stop := context.WithTimeout(ctx, 2*time.Minute)
	t.Cleanup(stop)
	return ctx, host
}

// serveConsole serves the console and api on host, over TLS, and returns the
// base URL. TLS makes the page a secure context, where WebCrypto exists, also
// for a browser in another container that reaches it on a non-loopback address.
func serveConsole(t *testing.T, host string, api *consoleAPI) string {
	t.Helper()
	mux := http.NewServeMux()
	mux.Handle("/app/", Handler())
	mux.Handle("/api/", api)
	l, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(mux)
	srv.Listener = l
	srv.StartTLS()
	t.Cleanup(func() { close(api.quit); srv.Close() })
	return srv.URL
}

// TestConsoleSmoke drives the assembled console in a headless browser: the
// stream opens once for the session, navigating back to a view serves its
// lists from the client store, and a recorded finding adds one row and
// leaves the others alone.
func TestConsoleSmoke(t *testing.T) {
	api := newConsoleAPI()
	ctx, host := smokeBrowser(t)
	base := serveConsole(t, host, api)

	do := func(actions ...chromedp.Action[chromedp.Void]) {
		t.Helper()
		if err := chromedp.Do(ctx, actions...); err != nil {
			t.Fatal(err)
		}
	}
	shown := func(crumb, sel string) string {
		return fmt.Sprintf(`document.getElementById("crumb").textContent===%s && !!document.querySelector(%s)`,
			strconv.Quote(crumb), strconv.Quote(sel))
	}
	visit := func(route, crumb, sel string) {
		t.Helper()
		do(chromedp.Evaluate[chromedp.Void]("location.hash="+strconv.Quote("#"+route)), until(shown(crumb, sel)))
	}
	const (
		overview    = `#engBody tr[data-go="/engagements/1"]`
		engagements = `#view tr[data-go="/engagements/1"]`
		firstRow    = `#fRows tr[data-key="1"]`
	)

	do(chromedp.Navigate(base+"/app/"), until(shown("Overview", overview)))
	for range 2 {
		visit("/engagements", "Engagements", engagements)
		visit("/findings", "Findings", firstRow)
	}
	visit("/", "Overview", overview)
	visit("/findings", "Findings", firstRow)

	for key, want := range map[string]int{
		"/api/activity/stream":           1,
		"/api/engagements?limit=7":       1,
		"/api/engagements?limit=100":     1,
		"/api/vulnerabilities?limit=200": 1,
	} {
		if got := api.count(key); got != want {
			t.Errorf("GET %s: %d requests, want %d", key, got, want)
		}
	}

	do(chromedp.Evaluate[chromedp.Void](`document.querySelector(` + strconv.Quote(firstRow) + `).dataset.smoke="kept"`))
	api.record(2, "Recorded live")
	do(until(`!!document.querySelector('#fRows tr[data-key="2"]')`))

	rows, err := chromedp.Run(ctx, chromedp.Evaluate[[]string](
		`Array.from(document.querySelectorAll("#fRows tr")).map(r => r.dataset.key + ":" + (r.dataset.smoke||""))`))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"2:", "1:kept"}; !slices.Equal(rows, want) {
		t.Errorf("findings rows = %q, want %q (one row added, the first kept)", rows, want)
	}
	if got := api.count("/api/vulnerabilities?limit=200"); got != 2 {
		t.Errorf("findings read %d times, want 2 (once on mount, once on the event)", got)
	}
	if got := api.count("/api/activity/stream"); got != 1 {
		t.Errorf("stream opened %d times, want 1", got)
	}
}

// enrolInBrowser enrols a key made by the browser for alice, from the
// Operators view.
func enrolInBrowser(ctx context.Context, t *testing.T, api *consoleAPI, base string) {
	t.Helper()
	if err := chromedp.Do(ctx,
		chromedp.Navigate(base+"/app/#/operators"),
		until(`!!document.querySelector('[data-enrol="1"]')`),
		chromedp.Evaluate[chromedp.Void](`document.querySelector('[data-label-for="1"]').value="smoke";
			document.querySelector('[data-enrol="1"]').click()`),
		until(`[...document.querySelectorAll("#opList .chip")].some(c => c.textContent === "in this browser")`),
	); err != nil {
		api.mu.Lock()
		defer api.mu.Unlock()
		t.Fatalf("enrol: %v (server: %v)", err, api.enrolErr)
	}
}

// TestConsoleEnrolsABrowserKey enrols an operator key made by the browser:
// WebCrypto's Ed25519 signature over the prepared statement must satisfy the
// harness's own verifier, and the private key must stay non-extractable.
func TestConsoleEnrolsABrowserKey(t *testing.T) {
	api := newConsoleAPI()
	ctx, host := smokeBrowser(t)
	base := serveConsole(t, host, api)
	enrolInBrowser(ctx, t, api, base)

	api.mu.Lock()
	keys, enrolErr := slices.Clone(api.keys), api.enrolErr
	api.mu.Unlock()
	if enrolErr != nil || len(keys) != 1 || keys[0]["label"] != "smoke" {
		t.Fatalf("enrolled %v, last error %v; want one key labelled smoke", keys, enrolErr)
	}

	held, err := chromedp.Run(ctx, chromedp.Evaluate[map[string]any](`new Promise((ok, no) => {
		const open = indexedDB.open("harness-operator-keys", 1);
		open.onerror = () => no(open.error);
		open.onsuccess = () => {
			const q = open.result.transaction("keys").objectStore("keys").getAll();
			q.onsuccess = () => { const k = q.result[0]; ok({ n: q.result.length, key_id: k.key_id, operator: k.operator, extractable: k.privateKey.extractable }); };
		};
	})`, chromedp.EvalAwaitPromise))
	if err != nil {
		t.Fatal(err)
	}
	if held["n"] != float64(1) || held["key_id"] != keys[0]["key_id"] || held["operator"] != "alice" || held["extractable"] != false {
		t.Errorf("browser holds %v, want the enrolled key for alice, not extractable", held)
	}
}

// TestConsoleSignsRoEAndHolds signs an engagement's RoE draft with a key the
// browser holds, then holds and releases the engagement from its header.
func TestConsoleSignsRoEAndHolds(t *testing.T) {
	api := newConsoleAPI()
	ctx, host := smokeBrowser(t)
	base := serveConsole(t, host, api)
	enrolInBrowser(ctx, t, api, base)

	eval := chromedp.Evaluate[chromedp.Void]
	if err := chromedp.Do(ctx,
		eval(`location.hash = "#/engagements/1"`),
		until(`!!document.querySelector('[data-sign-how] option[value^="key:"]')`),
		eval(`window.confirm = () => true;
			document.querySelector("[data-sign-att]").value = "reviewed";
			document.querySelector("[data-sign-go]").click()`),
		until(`/v1 in force/.test(document.getElementById("engRoE").textContent)`),
	); err != nil {
		api.mu.Lock()
		defer api.mu.Unlock()
		t.Fatalf("sign the RoE: %v (server: %v)", err, api.signErr)
	}
	roe, err := chromedp.Run(ctx, chromedp.Evaluate[string](`document.getElementById("engRoE").textContent`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(roe, "Assurancesigned") || !strings.Contains(roe, "reviewed") {
		t.Errorf("RoE panel = %q, want v1 in force, signed, with the attestation", roe)
	}

	if err := chromedp.Do(ctx,
		eval(`document.getElementById("ctlReason").value = "pause"; document.getElementById("ctlHold").click()`),
		until(`/Held since/.test(document.getElementById("view").textContent) && !!document.getElementById("ctlRelease")`),
		eval(`document.getElementById("ctlRelease").click()`),
		until(`!!document.getElementById("ctlHold") && !/Held since/.test(document.getElementById("view").textContent)`),
	); err != nil {
		t.Fatalf("hold and release: %v", err)
	}
	api.mu.Lock()
	defer api.mu.Unlock()
	if want := []string{"hold: pause", "release"}; !slices.Equal(api.controls, want) {
		t.Errorf("controls = %q, want %q", api.controls, want)
	}
}

// TestConsoleExportsTheAuditBundle exports from the engagement page: refused
// while a row is unsealed, then, once the operator agrees, exported recording
// it as unsealed.
func TestConsoleExportsTheAuditBundle(t *testing.T) {
	api := newConsoleAPI()
	ctx, host := smokeBrowser(t)
	base := serveConsole(t, host, api)
	if err := chromedp.Do(ctx,
		chromedp.Navigate(base+"/app/#/engagements/1"),
		until(`!!document.getElementById("engExport")`),
		chromedp.Evaluate[chromedp.Void](`window.confirm = () => true; document.getElementById("engExport").click()`),
		until(`/Audit bundle exported/.test(document.getElementById("toasts").textContent)`),
	); err != nil {
		t.Fatalf("export: %v", err)
	}
	toasts, err := chromedp.Run(ctx, chromedp.Evaluate[string](`document.getElementById("toasts").textContent`))
	if err != nil || !strings.Contains(toasts, "manifest abcdef012345") {
		t.Errorf("toasts = %q, %v", toasts, err)
	}
	if a, b := api.count("/api/engagements/1/export?depth=audit"), api.count("/api/engagements/1/export?depth=audit&allow_unsealed=1"); a != 1 || b != 1 {
		t.Errorf("export requests: %d refused, %d allowing unsealed rows; want one each", a, b)
	}
}

// TestConsoleExportsAFullBundle offers a finished engagement's full bundle,
// with the parts the operator chose, and shows its manifest's digest.
func TestConsoleExportsAFullBundle(t *testing.T) {
	api := newConsoleAPI()
	api.status = "complete"
	ctx, host := smokeBrowser(t)
	base := serveConsole(t, host, api)
	if err := chromedp.Do(ctx,
		chromedp.Navigate(base+"/app/#/engagements/1"),
		until(`!!document.getElementById("engExportFull")`),
		chromedp.Evaluate[chromedp.Void](`document.getElementById("engExportFull").click()`),
		until(`!!document.getElementById("exGo")`),
		chromedp.Evaluate[chromedp.Void](`window.confirm = () => true; document.getElementById("exAuth").click(); document.getElementById("exGo").click()`),
		until(`document.getElementById("engExported").textContent === "full bundle, manifest sha256 abcdef0123456789"`),
	); err != nil {
		t.Fatalf("export the full bundle: %v", err)
	}
	full := "/api/engagements/1/export?depth=full&include=evidence,authorization"
	if a, b := api.count(full), api.count(full+"&allow_unsealed=1"); a != 1 || b != 1 {
		t.Errorf("full export requests: %d refused, %d allowing unsealed rows; want one each", a, b)
	}
	toasts, err := chromedp.Run(ctx, chromedp.Evaluate[string](`document.getElementById("toasts").textContent`))
	if err != nil || !strings.Contains(toasts, "Full bundle exported") {
		t.Errorf("toasts = %q, %v", toasts, err)
	}
	// The export redraws the page, as the harness's event does; the digest stays.
	api.announce("engagement_exported", 1)
	if err := chromedp.Do(ctx, until(`!document.getElementById("exGo") && document.getElementById("engExported").textContent.endsWith("abcdef0123456789")`)); err != nil {
		t.Fatalf("the digest after the page redrew: %v", err)
	}
}

// TestConsoleShowsWhoActed shows what each client key did in an engagement,
// and names the key behind every live and past session.
func TestConsoleShowsWhoActed(t *testing.T) {
	api := newConsoleAPI()
	ctx, host := smokeBrowser(t)
	base := serveConsole(t, host, api)

	cells := func(sel string, col int) []string {
		t.Helper()
		js := fmt.Sprintf(`Array.from(document.querySelectorAll(%s)).map(r => r.cells[%d].textContent)`, strconv.Quote(sel), col)
		out, err := chromedp.Run(ctx, chromedp.Evaluate[[]string](js))
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	if err := chromedp.Do(ctx,
		chromedp.Navigate(base+"/app/#/engagements/1"),
		until(`document.querySelectorAll("#engAgents tbody tr").length === 2`),
	); err != nil {
		t.Fatalf("open the engagement: %v", err)
	}
	if got, want := cells("#engAgents tbody tr", 0), []string{"scanner k-scanne", "shared admin token or local stdio"}; !slices.Equal(got, want) {
		t.Errorf("agents = %q, want %q", got, want)
	}
	if got := cells("#engAgents tbody tr", 1); got[0] != "model-a / v3" || got[1] != "—" {
		t.Errorf("declared model = %q", got)
	}
	refusals, err := chromedp.Run(ctx, chromedp.Evaluate[string](`document.querySelector("#engAgents .chip.deny").textContent`))
	if err != nil || refusals != "2" {
		t.Errorf("refusals = %q, %v; want the key's 2 flagged", refusals, err)
	}

	if err := chromedp.Do(ctx,
		chromedp.Evaluate[chromedp.Void](`location.hash = "#/connections"`),
		until(`document.querySelectorAll("#connLive tbody tr").length === 2 && document.querySelectorAll("#connHist tbody tr").length === 2`),
	); err != nil {
		t.Fatalf("open connections: %v", err)
	}
	if got, want := cells("#connLive tbody tr", 2), []string{"scanner k-scanne", "admin token"}; !slices.Equal(got, want) {
		t.Errorf("live keys = %q, want %q", got, want)
	}
	if got, want := cells("#connHist tbody tr", 1), []string{"scanner k-scanne", "shared admin token or local stdio"}; !slices.Equal(got, want) {
		t.Errorf("session keys = %q, want %q", got, want)
	}
}

// TestConsoleApprovesAHeldCall decides a held call from the Inbox with a key
// the browser holds; the call leaves the list and the badge (which also counts
// the open checkpoint) from the decision's event.
func TestConsoleApprovesAHeldCall(t *testing.T) {
	api := newConsoleAPI()
	ctx, host := smokeBrowser(t)
	base := serveConsole(t, host, api)
	enrolInBrowser(ctx, t, api, base)

	eval := chromedp.Evaluate[chromedp.Void]
	if err := chromedp.Do(ctx,
		eval(`location.hash = "#/inbox"`),
		until(`!!document.querySelector('[data-sign="approval-1"] option[value^="key:"]') && document.getElementById("inboxBadge").textContent === "2"`),
		eval(`window.confirm = () => true;
			document.querySelector('input[name="dec-1"][value="approve"]').checked = true;
			document.querySelector('[data-sign="approval-1"] [data-sign-go]').click()`),
		until(`!document.querySelector('[data-sign="approval-1"]') && document.getElementById("inboxBadge").textContent === "1"`),
	); err != nil {
		api.mu.Lock()
		defer api.mu.Unlock()
		t.Fatalf("approve from the inbox: %v (server: %v)", err, api.signErr)
	}
	api.mu.Lock()
	defer api.mu.Unlock()
	if api.decision != "approved by alice" {
		t.Errorf("decision = %q, want approved by alice", api.decision)
	}
}

// TestConsoleAnswersACheckpoint answers the agent's blocking checkpoint from
// the Inbox with a key the browser holds; the answer submitted is the one
// signed, and the item leaves on its event.
func TestConsoleAnswersACheckpoint(t *testing.T) {
	api := newConsoleAPI()
	ctx, host := smokeBrowser(t)
	base := serveConsole(t, host, api)
	enrolInBrowser(ctx, t, api, base)

	eval := chromedp.Evaluate[chromedp.Void]
	if err := chromedp.Do(ctx,
		eval(`location.hash = "#/inbox"`),
		until(`!!document.querySelector('[data-sign="checkpoint-1"] option[value^="key:"]') && document.getElementById("inboxBadge").textContent === "2"`),
		eval(`window.confirm = () => true;
			document.querySelector('input[name="cp-1"][value="no"]').checked = true;
			document.querySelector('[data-answer="1"]').value = "stay in scope";
			document.querySelector('[data-sign="checkpoint-1"] [data-sign-go]').click()`),
		until(`document.getElementById("inboxCheckpoints").textContent === "" && document.getElementById("inboxBadge").textContent === "1"`),
	); err != nil {
		api.mu.Lock()
		defer api.mu.Unlock()
		t.Fatalf("answer from the inbox: %v (server: %v)", err, api.signErr)
	}
	api.mu.Lock()
	defer api.mu.Unlock()
	if want := "no: stay in scope (alice)"; api.answered != want {
		t.Errorf("answered = %q, want %q", api.answered, want)
	}
}

// TestConsoleEditsRoEClauses edits a draft's clauses in the structured editors,
// which write the document, and flags a scope the authorization does not
// cover before anyone signs.
func TestConsoleEditsRoEClauses(t *testing.T) {
	api := newConsoleAPI()
	ctx, host := smokeBrowser(t)
	base := serveConsole(t, host, api)

	if err := chromedp.Do(ctx,
		chromedp.Navigate(base+"/app/#/engagements/1"),
		until(`/inside authorization #1/.test(document.getElementById("roeFit").textContent)`),
		chromedp.Evaluate[chromedp.Void](`(() => {
			const box = document.getElementById("roeClauses");
			const set = (el, v) => { el.value = v; el.dispatchEvent(new Event("change", { bubbles: true })); };
			box.querySelector('button[data-add="assets"]').click();
			const row = box.querySelector('table[data-clause="assets"] tbody tr');
			set(row.querySelector('[data-k="match"]'), "192.0.2.10");
			set(row.querySelector('[data-k="criticality"]'), "crown_jewel");
			set(box.querySelector('[data-obj="deviation"] [data-k="max_approved"]'), "2");
			const capture = box.querySelector('[data-obj="evidence"] [data-k="http_capture"]');
			capture.checked = true;
			capture.dispatchEvent(new Event("change", { bubbles: true }));
			box.querySelector('[data-sec="overtness"]').open = true;
			set(box.querySelector('[data-obj="overtness"] [data-k="mode"]'), "stealth");
			set(box.querySelector('[data-obj="overtness"] [data-k="covert_authorizer"]'), "client CISO");
		})()`),
	); err != nil {
		t.Fatalf("edit the clauses: %v", err)
	}
	doc, err := chromedp.Run(ctx, chromedp.Evaluate[map[string]any](`JSON.parse(document.getElementById("roeDoc").value)`))
	if err != nil {
		t.Fatal(err)
	}
	got, _ := json.Marshal(map[string]any{"assets": doc["assets"], "deviation": doc["deviation"], "evidence": doc["evidence"], "overtness": doc["overtness"]})
	if want := `{"assets":[{"criticality":"crown_jewel","match":{"cidrs":["192.0.2.10/32"]}}],"deviation":{"max_approved":2},"evidence":{"http_capture":true},"overtness":{"covert":{"client_authorizer":"client CISO"},"mode":"stealth"}}`; string(got) != want {
		t.Errorf("document clauses = %s, want %s", got, want)
	}
	// A below-baseline mode without its covert clause is flagged before signing.
	if err := chromedp.Do(ctx, chromedp.Evaluate[chromedp.Void](`(() => {
		const box = document.getElementById("roeClauses");
		const el = box.querySelector('[data-obj="overtness"] [data-k="covert_authorizer"]');
		el.value = "";
		el.dispatchEvent(new Event("change", { bubbles: true }));
	})()`), until(`!document.querySelector('[data-obj="overtness"] [data-overtness-warn]').hidden`)); err != nil {
		t.Fatalf("flag the missing covert clause: %v", err)
	}

	if err := chromedp.Do(ctx,
		chromedp.Evaluate[chromedp.Void](`(() => {
			const raw = document.getElementById("roeDoc"), d = JSON.parse(raw.value);
			d.scope = { cidrs: ["192.0.2.10/32", "203.0.113.0/24"] };
			raw.value = JSON.stringify(d);
			raw.dispatchEvent(new Event("input"));
		})()`),
		until(`/outside the authorization/.test(document.getElementById("roeFit").textContent)`),
	); err != nil {
		t.Fatalf("flag a scope outside the authorization: %v", err)
	}

	// Dangerous classes are ticked, never typed; a preset replaces the clauses
	// and keeps the scope.
	if err := chromedp.Do(ctx,
		chromedp.Evaluate[chromedp.Void](`(() => {
			const box = document.getElementById("roeClauses");
			box.querySelector('[data-sec="permitted_dangerous_classes"]').open = true;
			const c = box.querySelector('[data-class="resource_exhaustion"]');
			c.checked = true;
			c.dispatchEvent(new Event("change", { bubbles: true }));
		})()`),
		until(`(JSON.parse(document.getElementById("roeDoc").value).permitted_dangerous_classes || []).join() === "resource_exhaustion"`),
		until(`!!document.querySelector('#roePreset option[value="detection_validation"]')`),
		chromedp.Evaluate[chromedp.Void](`(() => {
			window.confirm = () => true;
			const sel = document.getElementById("roePreset");
			sel.value = "detection_validation";
			sel.dispatchEvent(new Event("change"));
			document.getElementById("roeFromPreset").click();
		})()`),
		until(`(JSON.parse(document.getElementById("roeDoc").value).tools || []).some(t => t.pattern === "beacon_test_*")`),
	); err != nil {
		t.Fatalf("dangerous classes and presets: %v", err)
	}
	preset, err := chromedp.Run(ctx, chromedp.Evaluate[map[string]any](`JSON.parse(document.getElementById("roeDoc").value)`))
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := json.Marshal(preset["scope"]); string(got) != `{"cidrs":["192.0.2.10/32","203.0.113.0/24"]}` || preset["permitted_dangerous_classes"] != nil ||
		preset["overtness"] != nil {
		t.Errorf("after the preset = %v, want its clauses with the draft's scope kept", preset)
	}
}

// TestConsoleTriagesAFinding moves a finding by name, gives it an owner and a
// due date, then sets it aside under a signature from a key the browser
// holds; each change shows on the page's history as it lands. A fix shows as
// claimed until a retest verifies it.
func TestConsoleTriagesAFinding(t *testing.T) {
	api := newConsoleAPI()
	ctx, host := smokeBrowser(t)
	base := serveConsole(t, host, api)
	enrolInBrowser(ctx, t, api, base)

	eval := chromedp.Evaluate[chromedp.Void]
	history := func(n int) string {
		return fmt.Sprintf(`document.querySelectorAll("#tHist tr").length === %d`, n)
	}
	if err := chromedp.Do(ctx,
		eval(`location.hash = "#/findings/1"`),
		until(`!!document.getElementById("tMove") && document.getElementById("crumb").textContent === "Findings / #1"`),
		eval(`const s = document.getElementById("tMove"); s.value = "confirmed"; s.onchange();
			document.getElementById("tBy").value = "bob";
			document.getElementById("tNote").value = "reproduced";
			document.getElementById("tGo").click()`),
		until(history(1)+` && !!document.querySelector(".phead .chip.confirmed")`),
		eval(`document.getElementById("tOwner").value = "Web team";
			document.getElementById("tDue").value = "2000-01-31";
			document.getElementById("tAssignBy").value = "bob";
			document.getElementById("tAssign").click()`),
		until(history(3)+` && document.querySelector(".kv").textContent.includes("Web team") && !!document.querySelector(".kv .chip.deny")`),
		until(`!!document.querySelector('[data-sign="triage-1"] option[value^="key:"]')`),
		eval(`window.confirm = () => true;
			const m = document.getElementById("tMove"); m.value = "false_positive"; m.onchange();
			document.getElementById("tNote").value = "banner only";
			document.querySelector('[data-sign="triage-1"] [data-sign-go]').click()`),
		until(history(4)+` && !!document.querySelector("#tHist .chip.enabled") && !!document.querySelector(".phead .chip.false_positive")`),
	); err != nil {
		api.mu.Lock()
		defer api.mu.Unlock()
		t.Fatalf("triage from the finding page: %v (server: %v, applied: %q)", err, api.signErr, api.triaged)
	}
	api.mu.Lock()
	want := []string{
		"status_changed open→confirmed by bob",
		"owner_changed →Web team by bob",
		"due_date_changed →2000-01-31 by bob",
		"status_changed confirmed→false_positive by alice",
	}
	if !slices.Equal(api.triaged, want) {
		t.Errorf("applied = %q, want %q", api.triaged, want)
	}

	api.mu.Unlock()

	// A fix someone claims, then one a retest verifies, each announced on the
	// stream as the harness does.
	for i, step := range []struct {
		set   map[string]any
		shown string
	}{
		{map[string]any{"status": "remediated"}, `"remediated · claimed") && !!document.getElementById("tMove")`},
		{map[string]any{"fix_verified_at": "2026-01-03T00:00:00Z"}, `"remediated · verified") && !document.getElementById("tMove")`},
	} {
		api.mu.Lock()
		f := maps.Clone(api.findings[0])
		maps.Copy(f, step.set)
		api.findings[0] = f
		api.mu.Unlock()
		ev, _ := json.Marshal(map[string]any{"id": fmt.Sprintf("ev-fix-%d", i), "type": "finding_status_changed",
			"engagement_id": 1, "payload": map[string]any{"finding_id": 1}})
		api.events <- ev
		if err := chromedp.Do(ctx, until(`document.querySelector(".phead").textContent.includes(`+step.shown)); err != nil {
			t.Fatalf("%v shown: %v", step.set, err)
		}
	}
}

// TestConsoleShowsCapturedHTTP lists the engagement's captured exchanges and
// opens one: what the target sent is shown as text, never as markup.
func TestConsoleShowsCapturedHTTP(t *testing.T) {
	api := newConsoleAPI()
	ctx, host := smokeBrowser(t)
	base := serveConsole(t, host, api)
	if err := chromedp.Do(ctx,
		chromedp.Navigate(base+"/app/#/engagements/1"),
		until(`document.querySelectorAll("#engHTTP tbody tr [data-exchange]").length === 4`),
		chromedp.Evaluate[chromedp.Void](`document.querySelector("#engHTTP [data-exchange]").click()`),
		until(`document.getElementById("engHTTPDoc").textContent.includes("onerror")`),
	); err != nil {
		t.Fatalf("open the captured exchange: %v", err)
	}
	doc, err := chromedp.Run(ctx, chromedp.Evaluate[string](`document.getElementById("engHTTPDoc").textContent`))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"GET https://192.0.2.10/login → 200 (12 ms)", "Authorization: [masked]", `<img src=x onerror="window.pwned=1">`} {
		if !strings.Contains(doc, want) {
			t.Errorf("the exchange shows %q, missing %q", doc, want)
		}
	}
	injected, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`!!document.querySelector("#engHTTPDoc img") || window.pwned === 1`))
	if err != nil || injected {
		t.Errorf("the target's markup was rendered: %v, %v", injected, err)
	}

	// The report opens the exchange its finding cites.
	if err := chromedp.Do(ctx,
		chromedp.Evaluate[chromedp.Void](`location.hash = "#/report/1"`),
		until(`document.querySelectorAll("[data-exchange]").length === 1`),
		chromedp.Evaluate[chromedp.Void](`document.querySelector("[data-exchange]").click()`),
		until(`(document.getElementById("reportHTTPDoc")||{textContent:""}).textContent.includes("Authorization: [masked]")`),
	); err != nil {
		t.Fatalf("open the cited exchange from the report: %v", err)
	}
	label, err := chromedp.Run(ctx, chromedp.Evaluate[string](`document.querySelector("[data-exchange]").textContent`))
	if err != nil || label != "GET 192.0.2.10/login → 200" {
		t.Errorf("the cited exchange reads %q, %v", label, err)
	}
}

// TestConsoleShowsWhyAnAttemptFailed shows an attempt's cause, how it is
// known, and the agent's own notes beside it, as text.
func TestConsoleShowsWhyAnAttemptFailed(t *testing.T) {
	api := newConsoleAPI()
	ctx, host := smokeBrowser(t)
	base := serveConsole(t, host, api)
	if err := chromedp.Do(ctx,
		chromedp.Navigate(base+"/app/#/exploits/attempt/9"),
		until(`document.body.textContent.includes("signature:waf")`),
	); err != nil {
		t.Fatalf("open the attempt: %v", err)
	}
	page, err := chromedp.Run(ctx, chromedp.Evaluate[string](`document.querySelector(".kv").textContent`))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Cause", "defended", "signature:waf", "signatures v1", `<b onclick="window.pwned=1">blocked</b> by the WAF`, "never change the recorded cause"} {
		if !strings.Contains(page, want) {
			t.Errorf("the attempt shows %q, missing %q", page, want)
		}
	}
	if control, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`!!document.querySelector(".kv .chip.enabled")`)); err != nil || !control {
		t.Errorf("a defended attempt is not marked as a control's win: %v, %v", control, err)
	}
	injected, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`!!document.querySelector(".kv b[onclick]") || window.pwned === 1`))
	if err != nil || injected {
		t.Errorf("the agent's note was rendered as markup: %v, %v", injected, err)
	}
}

// TestConsoleRunsARetest sets up a retest of an engagement, starts it with
// the secret its check needs, and watches the finding's result arrive.
func TestConsoleRunsARetest(t *testing.T) {
	api := newConsoleAPI()
	ctx, host := smokeBrowser(t)
	base := serveConsole(t, host, api)
	if err := chromedp.Do(ctx,
		chromedp.Navigate(base+"/app/#/engagements/1"),
		until(`!!document.getElementById("engRetestOpen")`),
		chromedp.Evaluate[chromedp.Void](`document.getElementById("engRetestOpen").click()`),
		until(`!!document.querySelector('#engRetests [data-secret="PASSWORD"]')`),
	); err != nil {
		t.Fatalf("set up the retest: %v", err)
	}
	waiting, err := chromedp.Run(ctx, chromedp.Evaluate[string](`document.getElementById("engRetests").textContent`))
	if err != nil || !strings.Contains(waiting, "Sign its Rules of Engagement") || !strings.Contains(waiting, "retest engagement #2") {
		t.Errorf("the pending retest reads %q, %v", waiting, err)
	}
	// A retest event redraws the panel; a secret typed before it stays typed.
	if err := chromedp.Do(ctx,
		chromedp.Evaluate[chromedp.Void](`(() => { const i = document.querySelector('[data-secret="PASSWORD"]'); i.value = "s3cret"; i.typedBefore = true; })()`),
	); err != nil {
		t.Fatalf("type the secret: %v", err)
	}
	api.announce("retest_opened", 2)
	if err := chromedp.Do(ctx, until(`!document.querySelector('[data-secret="PASSWORD"]').typedBefore`)); err != nil {
		t.Fatalf("redraw the pending run: %v", err)
	}
	if kept, err := chromedp.Run(ctx, chromedp.Evaluate[string](`document.querySelector('[data-secret="PASSWORD"]').value`)); err != nil || kept != "s3cret" {
		t.Fatalf("after a redraw the secret reads %q, %v", kept, err)
	}
	if err := chromedp.Do(ctx,
		chromedp.Evaluate[chromedp.Void](`document.querySelector("[data-retest-start]").click()`),
		until(`(document.getElementById("retestResults4")||{textContent:""}).textContent.includes("fixed, verified")`),
	); err != nil {
		t.Fatalf("run the retest to a result: %v", err)
	}
	api.mu.Lock()
	secret := api.secret
	api.mu.Unlock()
	if secret != "s3cret" {
		t.Errorf("the run was started with secret %q", secret)
	}
	page, err := chromedp.Run(ctx, chromedp.Evaluate[string](`document.getElementById("engRetests").textContent`))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"finished", "#1", "exec-9", `<img src=x onerror="window.pwned=1">`} {
		if !strings.Contains(page, want) {
			t.Errorf("the retest shows %q, missing %q", page, want)
		}
	}
	if strings.Contains(page, "s3cret") {
		t.Error("the console shows the secret")
	}
	injected, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`!!document.querySelector("#engRetests img") || window.pwned === 1`))
	if err != nil || injected {
		t.Errorf("the target's text was rendered as markup: %v, %v", injected, err)
	}
	if got := api.count("/api/retests/4"); got < 1 {
		t.Error("the results were never read")
	}
}

// TestConsoleShowsScreenshots shows a screenshot as a thumbnail from an
// object URL, under the console's own CSP, on the engagement's evidence and
// on the finding it is attached to, and at full size on a click.
func TestConsoleShowsScreenshots(t *testing.T) {
	api := newConsoleAPI()
	api.findings[0]["engagement_id"] = 1
	ctx, host := smokeBrowser(t)
	base := serveConsole(t, host, api)
	loaded := func(sel string) string {
		return fmt.Sprintf(`(() => { const i = document.querySelector(%q); return !!i && i.src.startsWith("blob:") && i.complete && i.naturalWidth === 40; })()`, sel)
	}
	if err := chromedp.Do(ctx,
		chromedp.Navigate(base+"/app/#/engagements/1"),
		until(loaded("#engEvidence img[data-shot]")),
		chromedp.Evaluate[chromedp.Void](`document.querySelector("#engEvidence img[data-shot]").click()`),
		until(loaded("#engEvidenceFull img.shot-big")),
	); err != nil {
		t.Fatalf("show the engagement's screenshot: %v", err)
	}
	rows, err := chromedp.Run(ctx, chromedp.Evaluate[string](`document.getElementById("engEvidence").textContent`))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"screenshot", "image/png", "47.1 KiB", "finding #1", "tool_output", "tool runs #7", "cannot be secret-masked"} {
		if !strings.Contains(rows, want) {
			t.Errorf("the evidence list shows %q, missing %q", rows, want)
		}
	}
	if err := chromedp.Do(ctx,
		chromedp.Evaluate[chromedp.Void](`location.hash = "#/findings/1"`),
		until(loaded("#fShots img[data-shot]")),
	); err != nil {
		t.Fatalf("show the finding's screenshot: %v", err)
	}
	if got := api.count("/api/evidence/" + shotSHA); got != 1 {
		t.Errorf("the screenshot was fetched %d times, want once (kept as an object URL)", got)
	}
}

// TestConsoleTriagesCVEMatches works the CVE queue: a known exploited match
// in range is promoted to a finding, a product-only one set aside with a
// reason, and advisory text stays text.
func TestConsoleTriagesCVEMatches(t *testing.T) {
	api := newConsoleAPI()
	ctx, host := smokeBrowser(t)
	base := serveConsole(t, host, api)
	if err := chromedp.Do(ctx,
		chromedp.Navigate(base+"/app/#/engagements/1"),
		until(`document.querySelectorAll("#engCVEs [data-cve-triage]").length === 4`),
	); err != nil {
		t.Fatalf("show the CVE queue: %v", err)
	}
	queue, err := chromedp.Run(ctx, chromedp.Evaluate[string](`document.getElementById("engCVEs").textContent`))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"CVE-2026-94001", "KEV", "EPSS 42.0%", "version in range", "192.0.2.10:80/tcp", "nginx 1.27.3",
		"inside an affected range", "product only", "backported", "discovery sweep", `<img src=x onerror="window.pwned=1"> request smuggling`} {
		if !strings.Contains(queue, want) {
			t.Errorf("the queue shows %q, missing %q", queue, want)
		}
	}
	if injected, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`!!document.querySelector("#engCVEs img") || window.pwned === 1`)); err != nil || injected {
		t.Errorf("advisory text was rendered as markup: %v, %v", injected, err)
	}
	if err := chromedp.Do(ctx,
		chromedp.Evaluate[chromedp.Void](`document.querySelector('[data-cve-triage="promote"]').click()`),
		until(`document.getElementById("toasts").textContent.includes("Missing name")`),
		chromedp.Evaluate[chromedp.Void](`document.getElementById("cveBy").value = "alice"; window.prompt = () => "backported fix confirmed"`),
		chromedp.Evaluate[chromedp.Void](`document.querySelector('[data-cve-triage="promote"]').click()`),
		until(`!!document.querySelector('#engCVEs a[data-go="/findings/41"]')`),
		chromedp.Evaluate[chromedp.Void](`document.getElementById("cveBy").value = "alice"; document.querySelector('[data-cve-triage="dismiss"]').click()`),
		until(`document.getElementById("engCVEs").textContent.includes("alice: backported fix confirmed")`),
	); err != nil {
		t.Fatalf("triage the queue: %v", err)
	}
	if left, err := chromedp.Run(ctx, chromedp.Evaluate[int](`document.querySelectorAll("#engCVEs [data-cve-triage]").length`)); err != nil || left != 0 {
		t.Errorf("%d triage buttons left on triaged matches, %v", left, err)
	}
}

// TestConsoleImportsABountyProgram reads a HackerOne export as a program: the
// page shows what the harness enforces and what it cannot, offers the export
// as a neutral file to add the program's terms to, and records it with the
// scope the program maps to. An engagement under a program fills its draft
// RoE from the program's suggestion.
func TestConsoleImportsABountyProgram(t *testing.T) {
	api := newConsoleAPI()
	ctx, host := smokeBrowser(t)
	base := serveConsole(t, host, api)
	if err := chromedp.Do(ctx,
		chromedp.Navigate(base+"/app/#/authorizations"),
		until(`!!document.querySelector('[data-sign="authz"] option[value="attest"]') && document.getElementById("azTable").textContent.includes("1 asset not enforced")`),
		chromedp.Evaluate[chromedp.Void](`(() => {
			const dt = new DataTransfer();
			dt.items.add(new File(["identifier,asset_type\n"], "scopes_for_example.csv", { type: "text/csv" }));
			const doc = document.getElementById("azDoc");
			doc.files = dt.files;
			doc.dispatchEvent(new Event("change"));
			const fmt = document.getElementById("azProgFmt");
			fmt.value = "hackerone-csv";
			fmt.dispatchEvent(new Event("change"));
			document.getElementById("azProgRead").click();
		})()`),
		until(`document.getElementById("azScopeJSON").readOnly && document.getElementById("azProg").textContent.includes("com.example.android")`),
	); err != nil {
		t.Fatalf("read the program: %v", err)
	}
	shown, err := chromedp.Run(ctx, chromedp.Evaluate[map[string]any](`({
		scope: JSON.parse(document.getElementById("azScopeJSON").value), title: document.getElementById("azTitle").value,
		program: document.getElementById("azProg").textContent })`))
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := json.Marshal(shown["scope"]); string(got) != `{"deny":{"hostnames":["help.example.com"]},"hostnames":[".example.com"]}` ||
		shown["title"] != "Bug-bounty program" {
		t.Errorf("the form = %+v", shown)
	}
	for _, want := range []string{"not named by the file", "2 in scope, 1 out of scope", "in scope com.example.android", "Save as neutral file"} {
		if !strings.Contains(shown["program"].(string), want) {
			t.Errorf("the program shows %q, missing %q", shown["program"], want)
		}
	}

	// The neutral file has the program and room for its terms, and nothing
	// the neutral format would refuse.
	neutral, err := chromedp.Run(ctx, chromedp.Evaluate[map[string]any](`(async () => {
		let blob = null, name = "";
		URL.createObjectURL = (b) => { blob = b; return "blob:neutral"; };
		URL.revokeObjectURL = () => {};
		HTMLAnchorElement.prototype.click = function () { name = this.download; };
		document.getElementById("azClient").value = "Example Corp";
		document.getElementById("azProgNeutral").click();
		return { name, file: JSON.parse(await blob.text()) };
	})()`, chromedp.EvalAwaitPromise))
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := json.Marshal(neutral); !strings.Contains(string(got), `"name":"Example-Corp.program.json"`) ||
		!strings.Contains(string(got), `"format":"tester-harness-program"`) || !strings.Contains(string(got), `"name":"Example Corp"`) ||
		!strings.Contains(string(got), `"prohibited":[]`) || !strings.Contains(string(got), `"rubric":{}`) ||
		strings.Contains(string(got), "unsupported") || strings.Contains(string(got), "parser_version") {
		t.Errorf("neutral file = %s", got)
	}

	if err := chromedp.Do(ctx,
		chromedp.Evaluate[chromedp.Void](`(() => {
			const box = document.querySelector('[data-sign="authz"]'), how = box.querySelector("[data-sign-how]");
			how.value = "attest";
			how.dispatchEvent(new Event("change"));
			box.querySelector("[data-sign-by]").value = "alice";
			box.querySelector("[data-sign-att]").value = "accepted the program terms";
			window.confirm = () => true;
			box.querySelector("[data-sign-go]").click();
		})()`),
		until(`document.getElementById("toasts").textContent.includes("Authorization recorded") && document.getElementById("azProg").innerHTML === ""`),
	); err != nil {
		t.Fatalf("record the program: %v", err)
	}
	api.mu.Lock()
	rec := api.recorded
	api.mu.Unlock()
	if rec["program_format"] != "hackerone-csv" || rec["document"] != "identifier,asset_type\n" || rec["client_name"] != "Example Corp" ||
		!strings.Contains(rec["scope"], `"help.example.com"`) || rec["attested_by"] != "alice" {
		t.Errorf("recorded = %+v", rec)
	}

	api.mu.Lock()
	api.authz = programAuthorization()
	api.mu.Unlock()
	if err := chromedp.Do(ctx,
		chromedp.Navigate(base+"/app/#/engagements/1"),
		until(`!!document.getElementById("roeFromProgram")`),
		chromedp.Evaluate[chromedp.Void](`window.confirm = () => true; document.getElementById("roeFromProgram").click()`),
		until(`document.getElementById("roeDoc").value.includes("hydra")`),
	); err != nil {
		t.Fatalf("fill the draft from the program: %v", err)
	}
	filled, err := chromedp.Run(ctx, chromedp.Evaluate[map[string]any](`({
		doc: JSON.parse(document.getElementById("roeDoc").value), narrative: document.getElementById("roeNarr").value })`))
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := json.Marshal(filled["doc"]); !strings.Contains(string(got), `"deny":{"hostnames":["help.example.com"]}`) ||
		!strings.Contains(filled["narrative"].(string), "- self-xss") {
		t.Errorf("filled draft = %s / %q", got, filled["narrative"])
	}
}

// TestConsoleRendersAReport renders the engagement's report for each kind
// of reader, sends each profile's own arguments, shows the document as text,
// and keeps the report's priority order.
func TestConsoleRendersAReport(t *testing.T) {
	api := newConsoleAPI()
	ctx, host := smokeBrowser(t)
	base := serveConsole(t, host, api)
	if err := chromedp.Do(ctx,
		chromedp.Navigate(base+"/app/#/report/1"),
		until(`!!document.getElementById("rpProfile") && document.body.textContent.includes("Default credentials")`),
	); err != nil {
		t.Fatalf("open the report: %v", err)
	}
	order, err := chromedp.Run(ctx, chromedp.Evaluate[map[string]any](`({
		act: document.body.textContent.indexOf("Default credentials"), none: document.body.textContent.indexOf("Login over HTTP"),
		chips: Array.from(document.querySelectorAll(".panel .chip")).map(c => c.textContent) })`))
	if err != nil || order["act"].(float64) > order["none"].(float64) || !slices.Contains(toStrings(order["chips"]), "ACT") ||
		!slices.Contains(toStrings(order["chips"]), "not computed") {
		t.Errorf("findings = %+v, %v; want the act finding first and each finding's priority", order, err)
	}

	render := func(setup string) string {
		t.Helper()
		if err := chromedp.Do(ctx,
			chromedp.Evaluate[chromedp.Void](`(() => {
				document.getElementById("rpDoc").textContent = "";
				`+setup+`
				document.getElementById("rpProfile").dispatchEvent(new Event("change"));
				document.getElementById("rpRender").click();
			})()`),
			until(`document.getElementById("rpDoc").textContent !== "" && !document.getElementById("rpRender").disabled`),
		); err != nil {
			t.Fatalf("render %s: %v", setup, err)
		}
		doc, err := chromedp.Run(ctx, chromedp.Evaluate[string](`document.getElementById("rpDoc").textContent`))
		if err != nil {
			t.Fatal(err)
		}
		return doc
	}

	doc := render(`document.getElementById("rpProfile").value = "ticket"; document.getElementById("rpFinding").value = "2";`)
	if !strings.Contains(doc, "profile=ticket&format=markdown&finding_id=2") || !strings.Contains(doc, `<img src=x onerror="window.pwned=1">`) {
		t.Errorf("ticket = %q", doc)
	}
	shown, err := chromedp.Run(ctx, chromedp.Evaluate[map[string]any](`({
		img: !!document.querySelector("#rpDoc img"), pwned: window.pwned === 1, copy: document.getElementById("rpCopy").disabled,
		advisory: document.getElementById("rpAdvisory").hidden, finding: document.getElementById("rpFindingWrap").hidden })`))
	if err != nil || shown["img"] == true || shown["pwned"] == true || shown["copy"] == true || shown["advisory"] != true || shown["finding"] == true {
		t.Errorf("after the ticket: %+v, %v; want the document as text, copy enabled, the finding shown", shown, err)
	}

	doc = render(`document.getElementById("rpProfile").value = "disclosure"; document.getElementById("rpWithhold").checked = true;
		document.getElementById("rpCredits").value = "The example.org team";
		document.getElementById("rpTimeline").value = "2026-03-16 Reported to the vendor\n\n2026-03-01 Found\n";`)
	if want := "profile=disclosure&format=markdown&withhold_poc=true&credits=The+example.org+team&timeline=2026-03-16+Reported+to+the+vendor&timeline=2026-03-01+Found"; !strings.Contains(doc, want) {
		t.Errorf("disclosure = %q, want %q", doc, want)
	}

	doc = render(`document.getElementById("rpProfile").value = "bounty"; document.getElementById("rpFinding").value = "2";
		document.getElementById("rpSeverity").value = "bogus";`)
	disabled, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`document.getElementById("rpCopy").disabled && document.getElementById("rpDownload").disabled`))
	if !strings.HasPrefix(doc, "Not rendered: report: program_severity \"bogus\"") || err != nil || !disabled {
		t.Errorf("a refused render = %q (copy disabled %v, %v)", doc, disabled, err)
	}

	doc = render(`document.getElementById("rpProfile").value = "technical"; document.getElementById("rpFormat").value = "json";`)
	if !strings.HasPrefix(doc, "{\n  \"engagement\": {") {
		t.Errorf("json = %q, want it indented", doc)
	}
}

func toStrings(v any) []string {
	list, _ := v.([]any)
	out := make([]string, len(list))
	for i, x := range list {
		out[i], _ = x.(string)
	}
	return out
}

// TestConsoleFilesATicket previews finding 1's ticket, its text shown as
// text, then files exactly the ticket previewed and links to it.
func TestConsoleFilesATicket(t *testing.T) {
	api := newConsoleAPI()
	ctx, host := smokeBrowser(t)
	base := serveConsole(t, host, api)
	if err := chromedp.Do(ctx,
		chromedp.Navigate(base+"/app/#/findings/1"),
		until(`!!document.getElementById("kPreview")`),
		chromedp.Evaluate[chromedp.Void](`document.getElementById("kPreview").click()`),
		until(`!!document.getElementById("kFile")`),
	); err != nil {
		t.Fatalf("preview the ticket: %v", err)
	}
	shown, err := chromedp.Run(ctx, chromedp.Evaluate[map[string]any](`({
		title: document.getElementById("kTitle").textContent, body: document.getElementById("kBody").textContent,
		payload: JSON.parse(document.getElementById("kPayload").textContent), panel: document.getElementById("fTickets").textContent,
		injected: !!document.querySelector("#fTickets img") || window.pwned === 1 })`))
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := shown["payload"].(map[string]any)
	if shown["title"] != `<img src=x onerror="window.pwned=1"> Stored XSS` || !strings.Contains(shown["body"].(string), "## Remediation") ||
		payload["priority"] != "act" || !strings.Contains(shown["panel"].(string), "https://tickets.example.com") || shown["injected"] != false {
		t.Errorf("the preview = %+v", shown)
	}

	if err := chromedp.Do(ctx,
		chromedp.Evaluate[chromedp.Void](`document.getElementById("kFile").click()`),
		until(`document.getElementById("toasts").textContent.includes("Missing name")`),
		chromedp.Evaluate[chromedp.Void](`document.getElementById("kBy").value = "alice"; document.getElementById("kFile").click()`),
		until(`!!document.querySelector('#kFiled a[href="https://tickets.example.com/INC-7"][target="_blank"][rel~="noopener"]')`),
	); err != nil {
		t.Fatalf("file the ticket: %v", err)
	}
	api.mu.Lock()
	filing := maps.Clone(api.filing)
	api.mu.Unlock()
	if filing["tracker"] != "servicedesk" || filing["by"] != "alice" || filing["sha256"] != strings.Repeat("e", 64) ||
		filing["generated_at"] != "2026-01-02T03:04:05Z" {
		t.Errorf("filed with %+v, not the preview", filing)
	}

	// A filed finding's preview names its ticket and offers no second filing.
	if err := chromedp.Do(ctx, until(`(() => {
		const out = document.getElementById("kOut");
		if (out && out.hidden) document.getElementById("kPreview").click();
		return document.getElementById("fTickets").textContent.includes("Already filed as servicedesk INC-7 by alice") && !document.getElementById("kFile");
	})()`)); err != nil {
		t.Fatalf("preview a filed ticket: %v", err)
	}
}

// TestConsoleShowsTheAssetGraph shows each host with its services and the
// findings and attempts whose targets name them, the names pointing at it,
// what no host accounts for, and the OSINT the graph does not hold; target
// text stays text.
func TestConsoleShowsTheAssetGraph(t *testing.T) {
	api := newConsoleAPI()
	ctx, host := smokeBrowser(t)
	base := serveConsole(t, host, api)
	if err := chromedp.Do(ctx,
		chromedp.Navigate(base+"/app/#/engagements/1"),
		until(`!!document.querySelector('#engAssets [data-node="host:3"]')`),
	); err != nil {
		t.Fatalf("show the assets: %v", err)
	}
	shown, err := chromedp.Run(ctx, chromedp.Evaluate[map[string]any](`({
		host: document.querySelector('#engAssets [data-node="host:3"]').textContent,
		loose: document.getElementById("engAssetsLoose").textContent,
		panel: document.getElementById("engAssets").textContent,
		link: !!document.querySelector('#engAssets [data-node="host:3"] a[data-go="/findings/1"]'),
		injected: !!document.querySelector("#engAssets img") || window.pwned === 1 })`))
	if err != nil {
		t.Fatal(err)
	}
	for key, wants := range map[string][]string{
		"host":  {"app.example.com", "192.0.2.10", "crown jewel", "443/tcp", "https nginx 1.27.3", "#1 Seed finding", "1 attempt", "proven", "xss/stored"},
		"loose": {`<img src=x onerror="window.pwned=1"> panel`},
		"panel": {"1 host · 1 service · 1 not tied to a host", "example.com", "(1 subdomain)", "Other OSINT", "security@example.com"},
	} {
		for _, want := range wants {
			if !strings.Contains(shown[key].(string), want) {
				t.Errorf("%s shows %q, missing %q", key, shown[key], want)
			}
		}
	}
	if shown["link"] != true || shown["injected"] != false {
		t.Errorf("finding link %v, markup rendered %v", shown["link"], shown["injected"])
	}
}

// TestConsoleAddsATelegramTarget adds the operator-only kinds of target: a
// Telegram chat, which takes its chat id and its bot token (a password
// field), and a target for priority decisions at a minimum level.
func TestConsoleAddsATelegramTarget(t *testing.T) {
	api := newConsoleAPI()
	ctx, host := smokeBrowser(t)
	base := serveConsole(t, host, api)
	if err := chromedp.Do(ctx,
		chromedp.Navigate(base+"/app/#/alerts"),
		until(`!!document.getElementById("whFmt") && document.getElementById("whChat").hidden`),
		chromedp.Evaluate[chromedp.Void](`(() => {
			const set = (id, v) => { const el = document.getElementById(id); el.value = v; el.dispatchEvent(new Event("change")); };
			set("whFmt", "telegram"); set("whKinds", "finding_priority"); set("whMinPri", "attend");
			set("whName", "on-call"); set("whURL", "https://api.telegram.example.com");
			document.getElementById("whChat").value = "-1001234567890";
			document.getElementById("whSecret").value = "aaaa-bbbb-aaaa-bbbb";
			document.getElementById("whCreate").click();
		})()`),
		until(`document.getElementById("toasts").textContent.includes("Webhook added")`),
	); err != nil {
		t.Fatalf("add a telegram target: %v", err)
	}
	shown, err := chromedp.Run(ctx, chromedp.Evaluate[map[string]any](`({
		chat: document.getElementById("whChat").hidden, sev: document.getElementById("whSev").hidden,
		secretType: document.getElementById("whSecret").type, cleared: document.getElementById("whSecret").value })`))
	if err != nil {
		t.Fatal(err)
	}
	if shown["chat"] != false || shown["sev"] != true || shown["secretType"] != "password" || shown["cleared"] != "" {
		t.Errorf("the form = %+v", shown)
	}
	api.mu.Lock()
	req := maps.Clone(api.alert)
	api.mu.Unlock()
	opts, _ := req["options"].(map[string]any)
	kinds, _ := req["event_types"].([]any)
	if _, sent := opts["tls_ca_pem"]; sent || req["format"] != "telegram" || req["secret"] != "aaaa-bbbb-aaaa-bbbb" || opts["chat_id"] != "-1001234567890" ||
		opts["min_priority"] != "attend" || len(kinds) != 1 || kinds[0] != "finding_priority" || req["min_severity"] != "" {
		t.Errorf("added %+v", req)
	}
}

// TestConsoleAddsAnEmailTarget: an smtps:// URL turns the form into an email
// target's: recipients, sender and the user it signs in as, the secret as
// its password, sent as the generic text.
func TestConsoleAddsAnEmailTarget(t *testing.T) {
	api := newConsoleAPI()
	ctx, host := smokeBrowser(t)
	base := serveConsole(t, host, api)
	if err := chromedp.Do(ctx,
		chromedp.Navigate(base+"/app/#/alerts"),
		until(`!!document.getElementById("whTo") && document.getElementById("whTo").hidden`),
		chromedp.Evaluate[chromedp.Void](`(() => {
			const url = document.getElementById("whURL");
			url.value = "smtps://mail.example.com"; url.dispatchEvent(new Event("input"));
			document.getElementById("whName").value = "on-call mail";
			document.getElementById("whTo").value = "oncall@example.com, security@example.com";
			document.getElementById("whFrom").value = "harness@example.com";
			document.getElementById("whUser").value = "harness";
			document.getElementById("whSecret").value = "aaaa-bbbb-aaaa-bbbb";
			document.getElementById("whCA").value = "-----BEGIN CERTIFICATE-----\nprivate CA\n-----END CERTIFICATE-----";
		})()`),
	); err != nil {
		t.Fatalf("fill an email target: %v", err)
	}
	shown, err := chromedp.Run(ctx, chromedp.Evaluate[map[string]any](`({
		to: document.getElementById("whTo").hidden, fmt: document.getElementById("whFmt").hidden,
		secret: document.getElementById("whSecret").placeholder, ca: document.getElementById("whCAWrap").hidden })`))
	if err != nil || shown["to"] != false || shown["fmt"] != true || shown["secret"] != "password (when signing in)" || shown["ca"] != false {
		t.Fatalf("the email form = %+v, %v", shown, err)
	}
	if err := chromedp.Do(ctx,
		chromedp.Evaluate[chromedp.Void](`document.getElementById("whCreate").click()`),
		until(`document.getElementById("toasts").textContent.includes("Webhook added") && document.getElementById("whTo").hidden`),
	); err != nil {
		t.Fatalf("add the email target: %v", err)
	}
	api.mu.Lock()
	req := maps.Clone(api.alert)
	api.mu.Unlock()
	opts, _ := req["options"].(map[string]any)
	if req["format"] != "generic" || req["url"] != "smtps://mail.example.com" || req["secret"] != "aaaa-bbbb-aaaa-bbbb" ||
		opts["to"] != "oncall@example.com, security@example.com" || opts["from"] != "harness@example.com" || opts["username"] != "harness" ||
		opts["tls_ca_pem"] != "-----BEGIN CERTIFICATE-----\nprivate CA\n-----END CERTIFICATE-----" {
		t.Errorf("added %+v", req)
	}
}

// TestConsoleWatchesATerminal watches a session's pane, drawn as text with
// its 16 colours and bold kept, sends it a line signed with a key the
// browser holds and one attested by name and held for approval, and stops
// reading the pane when the operator leaves the page.
func TestConsoleWatchesATerminal(t *testing.T) {
	api := newConsoleAPI()
	ctx, host := smokeBrowser(t)
	base := serveConsole(t, host, api)
	enrolInBrowser(ctx, t, api, base)

	eval := chromedp.Evaluate[chromedp.Void]
	if err := chromedp.Do(ctx,
		eval(`location.hash = "#/engagements/1"`),
		until(`!!document.querySelector('[data-term-watch="engagement-1"]')`),
		eval(`document.querySelector('[data-term-watch="engagement-1"]').click()`),
		until(`document.getElementById("termPane").textContent.includes("uid=0(root)")`),
	); err != nil {
		t.Fatalf("watch the session: %v", err)
	}
	shown, err := chromedp.Run(ctx, chromedp.Evaluate[map[string]any](`(() => {
		const pane = document.getElementById("termPane");
		return { text: pane.textContent,
			bold: [...pane.querySelectorAll("span.t-fg1.t-bold")].map(s => s.textContent).join("|"),
			bg: [...pane.querySelectorAll("span.t-bg2")].map(s => s.textContent).join("|"),
			spans: pane.querySelectorAll("span").length, elements: pane.querySelectorAll("*").length,
			injected: !!pane.querySelector("img") || window.pwned === 1 };
	})()`))
	if err != nil {
		t.Fatal(err)
	}
	if shown["text"] != "root@box:~# id\nuid=0(root) <img src=x onerror=\"window.pwned=1\">red256" || shown["bold"] != "root" ||
		shown["bg"] != "uid=0(root)" || shown["spans"] != shown["elements"] || shown["injected"] != false {
		t.Errorf("the pane = %+v", shown)
	}

	if err := chromedp.Do(ctx,
		until(`!!document.querySelector('[data-sign="term-send"] option[value^="key:"]')`),
		eval(`window.confirm = () => true;
			document.getElementById("termLine").value = "id";
			document.querySelector('[data-sign="term-send"] [data-sign-go]').click()`),
		until(`document.getElementById("toasts").textContent.includes("Sent")`),
		eval(`const how = document.querySelector('[data-sign="term-send"] [data-sign-how]'); how.value = "attest"; how.onchange();
			document.querySelector('[data-sign="term-send"] [data-sign-by]').value = "bob";
			document.getElementById("termLine").value = "sqlmap -u https://app.example.com/";
			document.getElementById("termEnter").checked = false;
			document.querySelector('[data-sign="term-send"] [data-sign-go]').click()`),
		until(`document.getElementById("toasts").textContent.includes("Held for approval")`),
	); err != nil {
		api.mu.Lock()
		defer api.mu.Unlock()
		t.Fatalf("send to the session: %v (server: %v)", err, api.signErr)
	}
	api.mu.Lock()
	sent, panes := slices.Clone(api.sent), api.panes
	api.mu.Unlock()
	if len(sent) != 2 || sent[0]["command"] != "id" || sent[0]["by"] != "alice" || sent[0]["signed"] != true || sent[0]["enter"] != true ||
		sent[1]["by"] != "bob" || sent[1]["signed"] != false || sent[1]["enter"] != false || panes != 1 {
		t.Errorf("sent %+v with %d panes open", sent, panes)
	}

	// Leaving the page closes the stream, so the harness stops reading.
	if err := chromedp.Do(ctx, eval(`location.hash = "#/engagements"`)); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		api.mu.Lock()
		panes = api.panes
		api.mu.Unlock()
		if panes == 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if panes != 0 {
		t.Errorf("%d pane streams open after leaving the page", panes)
	}
}

// TestConsoleReviewsPriority shows the engagement's queue: each finding's
// decision with its rationale and rule, a finding decided below its
// severity marked so, target text as text, filtering and sorting, and a
// reload when a decision changes.
func TestConsoleReviewsPriority(t *testing.T) {
	api := newConsoleAPI()
	ctx, host := smokeBrowser(t)
	base := serveConsole(t, host, api)
	rows := `[...document.querySelectorAll("#engPriority [data-priority-row]")].map(r => r.getAttribute("data-priority-row")).join(",")`
	if err := chromedp.Do(ctx,
		chromedp.Navigate(base+"/app/#/engagements/1"),
		until(rows+` === "1,2"`),
	); err != nil {
		t.Fatalf("show the queue: %v", err)
	}
	shown, err := chromedp.Run(ctx, chromedp.Evaluate[map[string]any](`({
		act: document.querySelector('#engPriority [data-priority-row="1"]').textContent,
		track: document.querySelector('#engPriority [data-priority-row="2"]').textContent,
		panel: document.getElementById("engPriority").textContent,
		below: [...document.querySelectorAll('#engPriority .chip')].filter(c => c.textContent === "below its severity").map(c => c.closest("tr").getAttribute("data-priority-row")).join(","),
		injected: !!document.querySelector("#engPriority img") || window.pwned === 1 })`))
	if err != nil {
		t.Fatal(err)
	}
	for key, wants := range map[string][]string{
		"act":   {"act", "MEDIUM", "#1 Seed finding", "exploitation active", "rule none/*/*/*", "default@2"},
		"track": {"track", "below its severity", `<img src=x onerror="window.pwned=1"> admin panel`, "exploitation none"},
		"panel": {"1 act · 0 attend · 1 track", "1 not decided yet · 1 fixed or set aside, not ranked"},
	} {
		for _, want := range wants {
			if !strings.Contains(shown[key].(string), want) {
				t.Errorf("%s shows %q, missing %q", key, shown[key], want)
			}
		}
	}
	if shown["below"] != "2" || shown["injected"] != false {
		t.Errorf("below its severity on %v, markup rendered %v", shown["below"], shown["injected"])
	}

	eval := chromedp.Evaluate[chromedp.Void]
	set := func(id, value string) string {
		return fmt.Sprintf(`(() => { const s = document.getElementById(%q); s.value = %q; s.onchange(); })()`, id, value)
	}
	before := api.count("/api/engagements/1/priority")
	ev, _ := json.Marshal(map[string]any{"id": "ev-priority", "type": "finding_priority_changed", "engagement_id": 1})
	if err := chromedp.Do(ctx,
		eval(set("prSort", "severity")), until(rows+` === "2,1"`),
		eval(set("prFilter", "track")), until(rows+` === "2"`),
		eval(set("prFilter", "undecided")), until(rows+` === "3"`),
	); err != nil {
		t.Fatalf("filter and sort: %v", err)
	}
	api.events <- ev
	deadline := time.Now().Add(5 * time.Second)
	for api.count("/api/engagements/1/priority") == before && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if api.count("/api/engagements/1/priority") == before {
		t.Error("a priority change did not reload the queue")
	}
}

// TestConsoleShowsCapturedGRPC marks an HTTP/2 exchange and a gRPC call's
// status in the list, narrows the list by protocol, and opens the call to
// its method, status, trailers and messages, read as text.
func TestConsoleShowsCapturedGRPC(t *testing.T) {
	api := newConsoleAPI()
	ctx, host := smokeBrowser(t)
	base := serveConsole(t, host, api)
	row := `document.querySelector('#engHTTP [data-exchange-row="8"]')`
	if err := chromedp.Do(ctx,
		chromedp.Navigate(base+"/app/#/engagements/1"),
		until(row+` !== null`),
	); err != nil {
		t.Fatalf("list the captured exchanges: %v", err)
	}
	shown, err := chromedp.Run(ctx, chromedp.Evaluate[map[string]string](`({
		grpc: `+row+`.textContent,
		plain: document.querySelector('#engHTTP [data-exchange-row="7"]').textContent })`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(shown["grpc"], "HTTP/2") || !strings.Contains(shown["grpc"], "grpc 7 PERMISSION_DENIED") ||
		strings.Contains(shown["plain"], "HTTP/2") || strings.Contains(shown["plain"], "grpc") {
		t.Errorf("rows = %q", shown)
	}
	// One HTTP/2 connection's streams sit together under its header, in the
	// order they started, though another exchange started between them; a
	// connection with one exchange stays a plain row; ids are text.
	layout, err := chromedp.Run(ctx, chromedp.Evaluate[[]string](`Array.from(document.querySelectorAll("#engHTTP tbody tr")).map(tr =>
		(tr.dataset.conn ? "conn:" + tr.dataset.conn + ":" + tr.textContent : "row:" + tr.dataset.exchangeRow + (tr.classList.contains("conn-member") ? ":member" : "")))`))
	if err != nil {
		t.Fatal(err)
	}
	if len(layout) != 5 || layout[0] != "row:7" || !strings.HasPrefix(layout[1], `conn:<b class="pwn">conn-1</b>:`) || !strings.Contains(layout[1], "2 streams") ||
		layout[2] != "row:8:member" || layout[3] != "row:10:member" || layout[4] != "row:11" {
		t.Errorf("captured HTTP layout = %q", layout)
	}
	if injected, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`!!document.querySelector("#engHTTP i, #engHTTP .pwn")`)); err != nil || injected {
		t.Errorf("a connection id was rendered as markup: %v, %v", injected, err)
	}

	if err := chromedp.Do(ctx,
		chromedp.Evaluate[chromedp.Void](`(s => { s.value = "HTTP/2.0"; s.dispatchEvent(new Event("change")); })(document.getElementById("httpProto"))`),
		until(`document.querySelectorAll("#engHTTP [data-exchange-row]").length === 3 && `+row+` !== null`),
	); err != nil {
		t.Fatalf("narrow to HTTP/2: %v", err)
	}
	if got := api.count("/api/engagements/1/http-exchanges?protocol=HTTP%2F2.0"); got != 1 {
		t.Errorf("the list was asked for HTTP/2 %d times", got)
	}

	if err := chromedp.Do(ctx,
		chromedp.Evaluate[chromedp.Void](row+`.querySelector("[data-exchange]").click()`),
		until(`document.getElementById("engHTTPDoc").textContent.includes("gRPC")`),
	); err != nil {
		t.Fatalf("open the gRPC call: %v", err)
	}
	doc, err := chromedp.Run(ctx, chromedp.Evaluate[string](`document.getElementById("engHTTPDoc").textContent`))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"POST https://192.0.2.10/pkg.v1.Users/Get → 200 (3 ms) · HTTP/2.0", "Connection conn-1", "trailers:\nGrpc-Status: 7",
		"— gRPC —", "pkg.v1.Users/Get → 7 PERMISSION_DENIED: no access",
		`request message 1 (5 bytes): 1: "<b onclick=\"window.pwned=1\">bob</b>" 2 { 1: 150 } 3: <base64 //8=>`,
		"response message 1 (0 bytes, compressed): not read: compressed with snappy",
		"note: the response was kept only in part",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("the call shows\n%s\nmissing %q", doc, want)
		}
	}
	injected, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`!!document.querySelector("#engHTTPDoc b") || window.pwned === 1`))
	if err != nil || injected {
		t.Errorf("the target's markup was rendered: %v, %v", injected, err)
	}
}

// TestConsoleDetection imports a detection pack, reads an engagement's
// self-detectability report and approves a generated rule, with third-party
// rule titles shown as text throughout.
func TestConsoleDetection(t *testing.T) {
	api := newConsoleAPI()
	ctx, host := smokeBrowser(t)
	base := serveConsole(t, host, api)
	if err := chromedp.Do(ctx,
		chromedp.Navigate(base+"/app/#/detection/packs"),
		until(`!!document.getElementById("dpImport") && document.getElementById("drRows").textContent.includes("r-1")`),
		chromedp.Evaluate[chromedp.Void](`(() => {
			document.getElementById("dpName").value = "community";
			document.getElementById("dpLic").value = "DRL-1.1";
			const dt = new DataTransfer();
			dt.items.add(new File(["rules"], "pack.zip", { type: "application/zip" }));
			document.getElementById("dpFile").files = dt.files;
			document.getElementById("dpImport").click();
		})()`),
		until(`document.getElementById("dpList").textContent.includes("community") && document.getElementById("dpList").textContent.includes("DRL-1.1")`),
	); err != nil {
		t.Fatalf("import a pack: %v", err)
	}
	api.mu.Lock()
	pack := api.pack
	api.mu.Unlock()
	if pack["name"] != "community" || pack["license"] != "DRL-1.1" || pack["archive"] != "rules" {
		t.Errorf("imported pack = %v", pack)
	}

	if err := chromedp.Do(ctx,
		chromedp.Evaluate[chromedp.Void](`location.hash = "#/detection/1/self"`),
		until(`document.getElementById("view").textContent.includes("scan-rhythm") && document.getElementById("view").textContent.includes("web-tool-user-agent")`),
	); err != nil {
		t.Fatalf("self-detectability: %v", err)
	}
	shown, err := chromedp.Run(ctx, chromedp.Evaluate[map[string]any](`({
		text: document.getElementById("view").textContent.includes('<img src=x onerror="window.__pwned=1">'),
		imgs: document.querySelectorAll("#view img").length, pwned: !!window.__pwned })`))
	if err != nil {
		t.Fatal(err)
	}
	if shown["text"] != true || shown["imgs"] != float64(0) || shown["pwned"] != false {
		t.Errorf("a third-party rule title must be shown as text: %v", shown)
	}

	if err := chromedp.Do(ctx,
		chromedp.Evaluate[chromedp.Void](`location.hash = "#/detection/1/rules"`),
		until(`!!document.querySelector('[data-review="approve"]')`),
		chromedp.Evaluate[chromedp.Void](`(() => {
			document.getElementById("detBy").value = "alice";
			document.querySelector('[data-review="approve"]').click();
		})()`),
		until(`!document.querySelector('[data-review="approve"]') && document.getElementById("grRows").textContent.includes("alice")`),
	); err != nil {
		t.Fatalf("approve a generated rule: %v", err)
	}
	api.mu.Lock()
	review := api.review
	api.mu.Unlock()
	if review["decision"] != "approve" || review["by"] != "alice" {
		t.Errorf("review = %v", review)
	}
}

// TestConsoleBenchmarksAndLessons is the v0.9.0 loop smoke: a held-out score
// card is shown with its denominators and adoption verdict, and a lesson
// candidate can be opened, its card viewed and rejected — but its adopt form
// offers no unsigned path.
func TestConsoleBenchmarksAndLessons(t *testing.T) {
	api := newConsoleAPI()
	ctx, host := smokeBrowser(t)
	base := serveConsole(t, host, api)

	eval := chromedp.Evaluate[chromedp.Void]
	if err := chromedp.Do(ctx,
		chromedp.Navigate(base+"/app/"),
		until(`!!document.getElementById("view")`),
		eval(`location.hash = "#/benchmarks"`),
		until(`document.getElementById("crumb").textContent === "Benchmarks" && !!document.querySelector('#view tr[data-go="/benchmarks/1"]')`),
		eval(`document.querySelector('#view tr[data-go="/benchmarks/1"]').click()`),
		until(`document.querySelector(".phead").textContent.includes("Score card #1") &&
			document.getElementById("view").textContent.includes("adoption evidence") &&
			document.getElementById("view").textContent.includes("1 / 1")`),
	); err != nil {
		t.Fatal(err)
	}

	if err := chromedp.Do(ctx,
		eval(`location.hash = "#/lessons"`),
		until(`document.getElementById("crumb").textContent === "Research loop" && !!document.querySelector('[data-lesson="1"]')`),
		until(`document.getElementById("view").textContent.includes("never rated Act or Attend")`),
		eval(`document.querySelector('[data-lesson="1"]').click()`),
		until(`!!document.getElementById("lessonRun") && !!document.querySelector('[data-sign="lesson-1"]')`),
	); err != nil {
		t.Fatal(err)
	}

	// The adopt form is signature-only: no "attest by name" path exists.
	hasAttest, err := chromedp.Run(ctx, chromedp.Evaluate[bool](
		`[...document.querySelectorAll('[data-sign="lesson-1"] [data-sign-how] option')].some(o => o.textContent.includes("attest"))`))
	if err != nil {
		t.Fatal(err)
	}
	if hasAttest {
		t.Error("the lesson adopt form offers an unsigned path")
	}

	if err := chromedp.Do(ctx,
		eval(`document.getElementById("lessonRun").value = "1";
			document.getElementById("lessonBase").value = "1";
			document.getElementById("lessonCard").click()`),
		until(`document.getElementById("lessonCardOut2").textContent.includes("recall") && document.getElementById("lessonCardOut2").textContent.includes("1 / 1")`),
		eval(`document.getElementById("lessonWhy").value = "not worth the churn";
			document.getElementById("lessonReject").click()`),
		until(`document.getElementById("view").textContent.includes("rejected")`),
	); err != nil {
		api.mu.Lock()
		defer api.mu.Unlock()
		t.Fatalf("reject from the console: %v (server: status %q, why %q)", err, api.lessonStatus, api.lessonWhy)
	}
	api.mu.Lock()
	defer api.mu.Unlock()
	if api.lessonStatus != "rejected" || api.lessonWhy != "not worth the churn" {
		t.Errorf("recorded %q/%q, want rejected/not worth the churn", api.lessonStatus, api.lessonWhy)
	}
}

// TestConsoleReviewsAndSignsAPoC is the #180 PoC-review smoke: the drafted body
// is shown as text (markup in it does not run), and approval is a signed act.
func TestConsoleReviewsAndSignsAPoC(t *testing.T) {
	api := newConsoleAPI()
	ctx, host := smokeBrowser(t)
	base := serveConsole(t, host, api)
	enrolInBrowser(ctx, t, api, base)

	eval := chromedp.Evaluate[chromedp.Void]
	if err := chromedp.Do(ctx,
		chromedp.Navigate(base+"/app/#/pocs"),
		until(`!!document.querySelector('#view tr[data-go="/pocs/1"]')`),
		eval(`document.querySelector('#view tr[data-go="/pocs/1"]').click()`),
		until(`document.querySelector(".phead").textContent.includes("PoC #1") && !!document.querySelector('[data-sign="poc-1"] option[value^="key:"]')`),
		until(`document.querySelector("#view pre").textContent.includes("window.pwned=1")`),
	); err != nil {
		t.Fatal(err)
	}
	pwned, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`!!window.pwned`))
	if err != nil {
		t.Fatal(err)
	}
	if pwned {
		t.Error("the PoC body executed: it must be shown as text")
	}

	if err := chromedp.Do(ctx,
		eval(`window.confirm = () => true;
			document.querySelector('[data-sign="poc-1"] [data-sign-att]').value = "reviewed the code";
			document.querySelector('[data-sign="poc-1"] [data-sign-go]').click()`),
		until(`document.querySelector(".phead .chip.enabled") && document.getElementById("view").textContent.includes("approved")`),
	); err != nil {
		api.mu.Lock()
		defer api.mu.Unlock()
		t.Fatalf("approve from the console: %v (signed %t, status %q)", err, api.pocSigned, api.pocStatus)
	}
	api.mu.Lock()
	defer api.mu.Unlock()
	if !api.pocSigned || api.pocStatus != "approved" {
		t.Errorf("signed %t, status %q; want a signed approval", api.pocSigned, api.pocStatus)
	}
}

// TestConsoleShowsAccountabilityAndEngagementSurfaces drives the v0.9.5
// parity surfaces: the immutable accountability floor, and an engagement's
// vantages (fingerprint, pacing, egress), created-artifact ledger and
// captured-secret inventory. A value the mock includes is not rendered: the
// console reads metadata only.
func TestConsoleShowsAccountabilityAndEngagementSurfaces(t *testing.T) {
	api := newConsoleAPI()
	ctx, host := smokeBrowser(t)
	base := serveConsole(t, host, api)

	if err := chromedp.Do(ctx,
		chromedp.Navigate(base+"/app/#/accountability"),
		until(`/Immutable accountability floor/.test(document.body.textContent) && /signed_roe/.test(document.body.textContent)`),
		chromedp.Navigate(base+"/app/#/engagements/1"),
		until(`/dmz/.test(document.getElementById("engVantages").textContent)`),
		until(`/outstanding/.test(document.getElementById("engArtifacts").textContent)`),
		until(`/dmz password/.test(document.getElementById("engSecrets").textContent)`),
	); err != nil {
		t.Fatal(err)
	}
	text, err := chromedp.Run(ctx, chromedp.Evaluate[string](`document.getElementById("view").textContent`))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"smoke-agent/1", "http://proxy.example:3128", "dmz login", "demo token"} {
		if !strings.Contains(text, want) {
			t.Errorf("engagement surfaces omit %q", want)
		}
	}
	if strings.Contains(text, "should-never-render") {
		t.Error("a captured secret value reached the console")
	}
}

// TestConsoleInboxApprovesCapabilityRevision is the operator decision inbox
// path for the hot-reloadable capability layer: the staged revision shows its
// diff and provenance, and adopting it requires a signature from a key the
// browser holds.
func TestConsoleInboxApprovesCapabilityRevision(t *testing.T) {
	api := newConsoleAPI()
	api.capStaged = true
	ctx, host := smokeBrowser(t)
	base := serveConsole(t, host, api)
	enrolInBrowser(ctx, t, api, base)

	eval := chromedp.Evaluate[chromedp.Void]
	if err := chromedp.Do(ctx,
		eval(`location.hash = "#/inbox"`),
		until(`!!document.querySelector('[data-sign="capability-1"] option[value^="key:"]') &&
			document.getElementById("view").textContent.includes("Use httpx first.") &&
			document.getElementById("view").textContent.includes("web-recon")`),
		eval(`window.confirm = () => true;
			document.querySelector('[data-sign="capability-1"] [data-sign-att]').value = "reviewed the diff";
			document.querySelector('[data-sign="capability-1"] [data-sign-go]').click()`),
		until(`!document.querySelector('[data-sign="capability-1"]')`),
	); err != nil {
		api.mu.Lock()
		defer api.mu.Unlock()
		t.Fatalf("approve capability revision from the inbox: %v (adopted=%v)", err, api.capAdopted)
	}
	api.mu.Lock()
	defer api.mu.Unlock()
	if !api.capAdopted {
		t.Error("the signed adoption did not submit a signature envelope")
	}
}

// TestConsoleInboxRejectsCapabilityRevision rejects a staged revision with a
// rationale and holds the live engagement from the same inbox surface.
func TestConsoleInboxRejectsCapabilityRevisionAndHolds(t *testing.T) {
	api := newConsoleAPI()
	api.capStaged = true
	ctx, host := smokeBrowser(t)
	base := serveConsole(t, host, api)

	eval := chromedp.Evaluate[chromedp.Void]
	if err := chromedp.Do(ctx,
		chromedp.Navigate(base+"/app/#/inbox"),
		until(`!!document.querySelector('[data-cap-reject="1"]') && !!document.querySelector('[data-loop-hold="1"]')`),
		eval(`document.querySelector('[data-cap-note="1"]').value = "not needed";
			document.querySelector('[data-cap-by="1"]').value = "alice";
			document.querySelector('[data-cap-reject="1"]').click()`),
		until(`!document.querySelector('[data-sign="capability-1"]')`),
		eval(`document.querySelector('[data-loop-reason="1"]').value = "pause for review";
			document.querySelector('[data-loop-hold="1"]').click()`),
		until(`!!document.querySelector('[data-loop-release="1"]') && document.getElementById("inboxLoop").textContent.includes("held")`),
	); err != nil {
		t.Fatalf("reject and hold from the inbox: %v", err)
	}
	api.mu.Lock()
	defer api.mu.Unlock()
	if api.capRejected != "not needed (alice)" {
		t.Errorf("rejected = %q", api.capRejected)
	}
	if len(api.controls) != 1 || api.controls[0] != "hold: pause for review" {
		t.Errorf("controls = %v, want the hold from the inbox", api.controls)
	}
}
