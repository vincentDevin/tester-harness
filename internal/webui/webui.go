// Package webui serves the embedded operator dashboard and API docs (the WebUI).
// Everything is a static asset embedded with go:embed, so the harness stays a
// pure-Go, cross-compiling single binary with no Node build step.
package webui

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io/fs"
	"net/http"
	"strings"
	"time"
)

//go:embed dist
var distFS embed.FS

// Swagger UI (Apache-2.0) is embedded, with its licence and notice beside it,
// so the docs page loads nothing from anywhere but the harness. docs.html
// pins each file with Subresource Integrity as well.
//
//go:embed third_party/swagger-ui
var swaggerFS embed.FS

// SwaggerUIPath is where the docs page loads Swagger UI from.
const SwaggerUIPath = "/api/docs/swagger-ui/"

// swaggerTypes are the Swagger UI files served, by content type.
var swaggerTypes = map[string]string{
	"swagger-ui.css":                  "text/css; charset=utf-8",
	"swagger-ui-bundle.js":            "text/javascript; charset=utf-8",
	"swagger-ui-standalone-preset.js": "text/javascript; charset=utf-8",
}

// The console page is assembled once, at start, from an HTML shell, its
// stylesheets and its scripts, in these orders. The scripts are fragments of
// one closure: they share its scope, and run as a single inline block.
var (
	consoleCSS = []string{"tokens.css", "shell.css", "components.css", "views.css"}
	consoleJS  = []string{
		"core.js", "toasts.js", "security.js", "activity.js", "signing.js",
		"view-overview.js", "engagement-control.js", "roe-clauses.js", "evidence.js", "cve.js", "reports.js", "assets.js", "view-terminal.js", "priority.js", "view-engagements.js", "view-engagement-surfaces.js",
		"view-connections.js", "view-clients.js", "view-operators.js",
		"view-authorizations.js", "view-inbox.js", "view-alerts.js", "view-intercept.js",
		"tickets.js", "view-findings.js", "view-activity.js", "view-coverage.js", "view-detection.js", "view-jobs.js",
		"view-audit.js", "view-payloads.js", "view-exploits.js", "view-benchmarks.js", "view-lessons.js", "view-pocs.js", "view-accountability.js", "router.js", "modal.js",
		"boot.js",
	}
)

const (
	cssSlot = "<!--console:css-->"
	jsSlot  = "<!--console:js-->"
	jsOpen  = "\n(function () {\n  \"use strict\";\n"
	jsClose = "})();\n"
)

// assembleConsole builds the console page from fsys (rooted at dist).
func assembleConsole(fsys fs.FS) ([]byte, error) {
	shell, err := fs.ReadFile(fsys, "console.html")
	if err != nil {
		return nil, fmt.Errorf("console shell: %w", err)
	}
	if bytes.Count(shell, []byte(cssSlot)) != 1 || bytes.Count(shell, []byte(jsSlot)) != 1 {
		return nil, fmt.Errorf("console shell must hold %s and %s once each", cssSlot, jsSlot)
	}
	var css, js bytes.Buffer
	for _, name := range consoleCSS {
		b, err := fs.ReadFile(fsys, "css/"+name)
		if err != nil {
			return nil, fmt.Errorf("console stylesheet: %w", err)
		}
		css.Write(b)
	}
	js.WriteString(jsOpen)
	for _, name := range consoleJS {
		b, err := fs.ReadFile(fsys, "js/"+name)
		if err != nil {
			return nil, fmt.Errorf("console script: %w", err)
		}
		js.Write(b)
	}
	js.WriteString(jsClose)
	page := bytes.Replace(shell, []byte(cssSlot), append(append([]byte("<style>"), css.Bytes()...), "</style>"...), 1)
	return bytes.Replace(page, []byte(jsSlot), append(append([]byte("<script>"), js.Bytes()...), "</script>"...), 1), nil
}

// consolePage is the assembled console. A file missing from the lists above
// stops the process at start rather than serving a broken console.
var consolePage = func() []byte {
	sub, err := fs.Sub(distFS, "dist")
	if err == nil {
		var page []byte
		if page, err = assembleConsole(sub); err == nil {
			return page
		}
	}
	panic("webui: " + err.Error())
}()

// The dashboard holds the bearer token in the page, so script execution is
// limited to its single inline <script> block (pinned by hash): injected markup
// cannot run code. Inline style attributes are still allowed.
var dashboardCSP = buildCSP(scriptHashSource(consolePage), "'self' 'unsafe-inline'")

// The docs page runs its one inline bootstrap (pinned by hash) and the
// embedded Swagger UI. Swagger UI styles elements inline.
var docsCSP = func() string {
	page, err := distFS.ReadFile("dist/docs.html")
	if err != nil {
		panic("webui: " + err.Error())
	}
	return buildCSP("'self' "+scriptHashSource(page), "'self' 'unsafe-inline'")
}()

// buildCSP allows blob: images so the console can show a screenshot it
// fetched with the operator's token from an object URL.
func buildCSP(scriptSrc, styleSrc string) string {
	return "default-src 'self'; script-src " + scriptSrc + "; style-src " + styleSrc +
		"; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; object-src 'none'" +
		"; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
}

// scriptHashSource returns the CSP hash source for the first inline <script>
// block of a page, or 'none' (no script runs) if there is none.
func scriptHashSource(page []byte) string {
	start := bytes.Index(page, []byte("<script>"))
	if start < 0 {
		return "'none'"
	}
	body := page[start+len("<script>"):]
	end := bytes.Index(body, []byte("</script>"))
	if end < 0 {
		return "'none'"
	}
	sum := sha256.Sum256(body[:end])
	return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}

func serve(body []byte, err error, contentType, csp string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if err != nil {
			http.Error(w, "asset unavailable", http.StatusInternalServerError)
			return
		}
		h := w.Header()
		h.Set("Content-Type", contentType)
		h.Set("Cache-Control", "no-cache")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		if csp != "" {
			h.Set("Content-Security-Policy", csp)
		}
		_, _ = w.Write(body)
	})
}

func serveFile(name, contentType, csp string) http.Handler {
	body, err := distFS.ReadFile("dist/" + name)
	return serve(body, err, contentType, csp)
}

// Handler serves the dashboard shell for any /app/* path (single-page app).
func Handler() http.Handler {
	return serve(consolePage, nil, "text/html; charset=utf-8", dashboardCSP)
}

// Docs serves the Swagger UI API documentation page.
func Docs() http.Handler { return serveFile("docs.html", "text/html; charset=utf-8", docsCSP) }

// SwaggerUI serves the embedded Swagger UI files under SwaggerUIPath. They
// change only with the binary: a client revalidates with its ETag.
func SwaggerUI() http.Handler {
	type asset struct {
		body        []byte
		ctype, etag string
	}
	assets := map[string]asset{}
	for name, ctype := range swaggerTypes {
		body, err := swaggerFS.ReadFile("third_party/swagger-ui/" + name)
		if err != nil {
			panic("webui: " + err.Error())
		}
		sum := sha256.Sum256(body)
		assets[name] = asset{body: body, ctype: ctype, etag: `"` + hex.EncodeToString(sum[:16]) + `"`}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a, ok := assets[strings.TrimPrefix(r.URL.Path, SwaggerUIPath)]
		if !ok {
			http.NotFound(w, r)
			return
		}
		h := w.Header()
		h.Set("Content-Type", a.ctype)
		h.Set("Cache-Control", "no-cache")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("ETag", a.etag)
		http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(a.body))
	})
}

// OpenAPISpec serves the OpenAPI 3.0 specification for the API.
func OpenAPISpec() http.Handler {
	return serveFile("openapi.json", "application/json; charset=utf-8", "")
}
