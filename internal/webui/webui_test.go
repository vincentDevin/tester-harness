package webui

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"tester-harness/internal/report"
)

func TestDocsAndOpenAPISpec(t *testing.T) {
	rec := httptest.NewRecorder()
	Docs().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/docs", nil))
	if rec.Code != 200 || !strings.Contains(strings.ToLower(rec.Body.String()), "swagger") {
		t.Errorf("docs page = %d, body missing swagger", rec.Code)
	}

	rec = httptest.NewRecorder()
	OpenAPISpec().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/openapi.json", nil))
	if rec.Code != 200 {
		t.Fatalf("spec = %d", rec.Code)
	}
	var spec map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &spec); err != nil {
		t.Fatalf("openapi.json is not valid JSON: %v", err)
	}
	if spec["openapi"] == nil || spec["paths"] == nil {
		t.Error("openapi.json missing openapi/paths")
	}
	if paths, ok := spec["paths"].(map[string]any); !ok || paths["/api/engagements"] == nil {
		t.Error("openapi.json missing the engagements path")
	}
}

// The report route documents exactly the profiles the reporter has.
func TestOpenAPIReportProfiles(t *testing.T) {
	rec := httptest.NewRecorder()
	OpenAPISpec().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/openapi.json", nil))
	var spec struct {
		Paths map[string]struct {
			Get struct {
				Parameters []struct {
					Name   string `json:"name"`
					Schema struct {
						Enum []string `json:"enum"`
					} `json:"schema"`
				} `json:"parameters"`
			} `json:"get"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &spec); err != nil {
		t.Fatal(err)
	}
	var documented []string
	for _, p := range spec.Paths["/api/engagements/{id}/report"].Get.Parameters {
		if p.Name == "profile" {
			documented = p.Schema.Enum
		}
	}
	if want := report.NewCoreReporter().Profiles(); !slices.Equal(documented, want) {
		t.Errorf("documented profiles = %v, want %v", documented, want)
	}
}

func TestHandlerServesDashboard(t *testing.T) {
	rec := httptest.NewRecorder()
	Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/app/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("content-type = %q, want text/html", ct)
	}
	body := rec.Body.String()
	for _, want := range []string{"tester-harness", "/api/analytics/summary", "/api/activity/stream", "Live activity", "HARNESS_HTTP_TOKEN"} {
		if !strings.Contains(body, want) {
			t.Errorf("dashboard HTML missing %q", want)
		}
	}
}

func TestDashboardCSPPinsInlineScript(t *testing.T) {
	rec := httptest.NewRecorder()
	Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/app/", nil))
	csp := rec.Header().Get("Content-Security-Policy")
	body := rec.Body.String()

	start, end := strings.Index(body, "<script>"), strings.Index(body, "</script>")
	if start < 0 || end < start {
		t.Fatal("dashboard has no inline script block")
	}
	sum := sha256.Sum256([]byte(body[start+len("<script>") : end]))
	want := "script-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "';"
	if !strings.Contains(csp, want) {
		t.Errorf("CSP does not pin the served inline script\n got: %s\nwant: %s", csp, want)
	}
	// A screenshot fetched with the token is shown from an object URL; blob:
	// is allowed for images only.
	for _, need := range []string{"frame-ancestors 'none'", "object-src 'none'", "base-uri 'none'", "connect-src 'self'", "img-src 'self' data: blob:;"} {
		if !strings.Contains(csp, need) {
			t.Errorf("CSP missing %q: %s", need, csp)
		}
	}
	if strings.Count(csp, "blob:") != 1 {
		t.Errorf("blob: is allowed beyond images: %s", csp)
	}
	if _, rest, ok := strings.Cut(csp, "script-src"); !ok {
		t.Errorf("dashboard CSP has no script-src: %s", csp)
	} else if scriptSrc, _, _ := strings.Cut(rest, ";"); strings.Contains(scriptSrc, "unsafe-inline") {
		t.Errorf("dashboard script-src must not allow unsafe-inline: %s", csp)
	}
	for h, v := range map[string]string{"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer"} {
		if got := rec.Header().Get(h); got != v {
			t.Errorf("%s = %q, want %q", h, got, v)
		}
	}
}

// A hash-pinned script-src blocks inline event handlers, and data must never be
// interpolated into one, so the page must not contain any.
func TestDashboardHasNoInlineEventHandlers(t *testing.T) {
	body := consolePage
	if m := regexp.MustCompile(`\son[a-z]+\s*=\s*["']`).Find(body); m != nil {
		t.Errorf("inline event handler attribute found: %q (use data-go / addEventListener)", m)
	}
	if !strings.Contains(string(body), `"'":"&#39;"`) {
		t.Error("esc() must escape single quotes")
	}
}

// The docs page loads Swagger UI from the harness, each file pinned to the
// embedded bytes, and its CSP lets nothing else run or load.
func TestDocsLoadNothingFromElsewhere(t *testing.T) {
	body, err := distFS.ReadFile("dist/docs.html")
	if err != nil {
		t.Fatal(err)
	}
	if m := regexp.MustCompile(`(?:src|href)="(?:https?:)?//`).Find(body); m != nil {
		t.Errorf("docs.html loads from elsewhere: %s", m)
	}
	if m := regexp.MustCompile(`\son[a-z]+\s*=\s*["']`).Find(body); m != nil {
		t.Errorf("inline event handler attribute found: %q", m)
	}
	refs := regexp.MustCompile(`(?:src|href)="`+regexp.QuoteMeta(SwaggerUIPath)+`([^"]+)" integrity="(sha384-[^"]+)"`).FindAllSubmatch(body, -1)
	if len(refs) != len(swaggerTypes) {
		t.Fatalf("docs.html pins %d Swagger UI files, want %d", len(refs), len(swaggerTypes))
	}
	for _, r := range refs {
		embedded, err := swaggerFS.ReadFile("third_party/swagger-ui/" + string(r[1]))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha512.Sum384(embedded)
		if want := "sha384-" + base64.StdEncoding.EncodeToString(sum[:]); string(r[2]) != want {
			t.Errorf("%s is pinned as %s, the embedded file is %s", r[1], r[2], want)
		}
	}
	for _, name := range []string{"LICENSE", "NOTICE"} {
		if _, err := swaggerFS.ReadFile("third_party/swagger-ui/" + name); err != nil {
			t.Errorf("Swagger UI's %s is not kept beside it: %v", name, err)
		}
	}

	rec := httptest.NewRecorder()
	Docs().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/docs", nil))
	csp := rec.Header().Get("Content-Security-Policy")
	script := regexp.MustCompile(`script-src ([^;]+)`).FindStringSubmatch(csp)
	if script == nil || script[1] != "'self' "+scriptHashSource(body) || strings.Contains(csp, "http") {
		t.Errorf("docs CSP = %s", csp)
	}
}

func TestSwaggerUIServesItsFiles(t *testing.T) {
	h := SwaggerUI()
	for name, ctype := range swaggerTypes {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, SwaggerUIPath+name, nil))
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != ctype || rec.Body.Len() < 1000 ||
			rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s = %d %s, %d bytes", name, rec.Code, rec.Header().Get("Content-Type"), rec.Body.Len())
		}
		again := httptest.NewRequest(http.MethodGet, SwaggerUIPath+name, nil)
		again.Header.Set("If-None-Match", rec.Header().Get("ETag"))
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, again)
		if rec.Code != http.StatusNotModified {
			t.Errorf("%s revalidated = %d", name, rec.Code)
		}
	}
	for _, name := range []string{"LICENSE", "../docs.html", "swagger-ui-bundle.js.map", ""} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, SwaggerUIPath+name, nil))
		if rec.Code != http.StatusNotFound {
			t.Errorf("%q = %d", name, rec.Code)
		}
	}
}

// The docs page's rail lists the console's sections, in its order.
func TestDocsRailMatchesTheConsole(t *testing.T) {
	label := regexp.MustCompile(`<a class="nav[^"]*"[^>]*>(?:<svg.*?</svg>)?<span class="lbl">([^<]+)</span>`)
	labels := func(name string) []string {
		body, err := distFS.ReadFile("dist/" + name)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, m := range label.FindAllSubmatch(body, -1) {
			out = append(out, string(m[1]))
		}
		return out
	}
	console, docs := labels("console.html"), labels("docs.html")
	if strings.Join(console, ",") != strings.Join(docs, ",") {
		t.Errorf("docs rail %v, console rail %v", docs, console)
	}
}

func TestScriptHashSourceFindsTheBlockAfterExternalScripts(t *testing.T) {
	page := []byte(`<script src="/a.js"></script><script>boot()</script>`)
	sum := sha256.Sum256([]byte("boot()"))
	if got := scriptHashSource(page); got != "'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'" {
		t.Errorf("hash = %s", got)
	}
	if got := scriptHashSource([]byte("<script>unclosed")); got != "'none'" {
		t.Errorf("unclosed block = %s", got)
	}
}

func TestScriptHashSourceFallsBackToNone(t *testing.T) {
	if got := scriptHashSource(nil); got != "'none'" {
		t.Errorf("empty page = %q, want 'none'", got)
	}
	if got := scriptHashSource([]byte(`{"openapi":"3.0.0"}`)); got != "'none'" {
		t.Errorf("page without inline script = %q, want 'none'", got)
	}
}

func TestAssembleConsole(t *testing.T) {
	sub, err := fs.Sub(distFS, "dist")
	if err != nil {
		t.Fatal(err)
	}
	again, err := assembleConsole(sub)
	if err != nil || !bytes.Equal(again, consolePage) {
		t.Fatalf("assembling twice differs: %v", err)
	}
	if n := bytes.Count(consolePage, []byte("<script>")); n != 1 {
		t.Errorf("the console has %d script blocks, want exactly one", n)
	}
	if bytes.Contains(consolePage, []byte(cssSlot)) || bytes.Contains(consolePage, []byte(jsSlot)) {
		t.Error("a slot was left unfilled")
	}
	// The files run in list order: each section after the one before it.
	last := -1
	for _, marker := range []string{"function token()", "---------- toasts", "---------- live activity", "---------- Overview",
		"---------- Exploits", "---------- router", "---------- boot"} {
		i := bytes.Index(consolePage, []byte(marker))
		if i <= last {
			t.Errorf("%q is out of order (at %d, after %d)", marker, i, last)
		}
		last = i
	}
	// Every script and stylesheet on disk is listed, and every listed one exists.
	for dir, list := range map[string][]string{"js": consoleJS, "css": consoleCSS} {
		entries, err := fs.ReadDir(sub, dir)
		if err != nil {
			t.Fatal(err)
		}
		listed := map[string]bool{}
		for _, n := range list {
			listed[n] = true
		}
		for _, e := range entries {
			if !listed[e.Name()] {
				t.Errorf("%s/%s is not in the assembly list, so it would never be served", dir, e.Name())
			}
		}
		if len(entries) != len(list) {
			t.Errorf("%s: %d files on disk, %d listed", dir, len(entries), len(list))
		}
	}
}

func TestAssembleConsoleFailsLoudly(t *testing.T) {
	good := fstest.MapFS{"console.html": {Data: []byte("<html>" + cssSlot + jsSlot + "</html>")}}
	for _, n := range consoleCSS {
		good["css/"+n] = &fstest.MapFile{Data: []byte("a{}")}
	}
	for _, n := range consoleJS {
		good["js/"+n] = &fstest.MapFile{Data: []byte("var x;\n")}
	}
	if page, err := assembleConsole(good); err != nil || !bytes.Contains(page, []byte(jsOpen+"var x;")) {
		t.Fatalf("a complete set = %q, %v", page, err)
	}
	for name, mutate := range map[string]func(fstest.MapFS){
		"no shell":          func(m fstest.MapFS) { delete(m, "console.html") },
		"a script missing":  func(m fstest.MapFS) { delete(m, "js/boot.js") },
		"a stylesheet gone": func(m fstest.MapFS) { delete(m, "css/views.css") },
		"slot twice":        func(m fstest.MapFS) { m["console.html"] = &fstest.MapFile{Data: []byte(cssSlot + cssSlot + jsSlot)} },
		"no script slot":    func(m fstest.MapFS) { m["console.html"] = &fstest.MapFile{Data: []byte(cssSlot)} },
	} {
		m := fstest.MapFS{}
		for k, v := range good {
			m[k] = v
		}
		mutate(m)
		if _, err := assembleConsole(m); err == nil {
			t.Errorf("%s: assembled", name)
		}
	}
}

func TestServeFileMissingAsset(t *testing.T) {
	rec := httptest.NewRecorder()
	serveFile("missing.html", "text/html", "").ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "asset unavailable") {
		t.Errorf("got %d %q, want 500 asset unavailable", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Content-Security-Policy") != "" {
		t.Error("error response must not carry asset headers")
	}
}
