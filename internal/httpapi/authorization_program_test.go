package httpapi

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	pgdb "tester-harness/internal/database/postgres"
)

const programJSON = `{"format": "tester-harness-program", "version": 1, "program": {
  "name": "Example Corp",
  "in_scope": [{"type": "wildcard", "value": "*.example.com"}, {"type": "other", "value": "com.example.app"}],
  "out_of_scope": [{"type": "domain", "value": "help.example.com"}],
  "excluded_vulnerability_types": ["self-xss"], "prohibited": ["brute_force"]}}`

// postForm posts a multipart form to path, with doc as its document part
// when given.
func postForm(t *testing.T, h http.Handler, path, doc string, fields map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	for k, v := range fields {
		_ = mw.WriteField(k, v)
	}
	if doc != "" {
		part, err := mw.CreateFormFile("document", "program.json")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = part.Write([]byte(doc))
	}
	_ = mw.Close()
	req := httptest.NewRequest(http.MethodPost, path, &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

type parsedProgram struct {
	Program struct {
		Name          string `json:"name"`
		Format        string `json:"format"`
		ParserVersion int    `json:"parser_version"`
		Unsupported   []struct {
			InScope bool   `json:"in_scope"`
			Reason  string `json:"reason"`
		} `json:"unsupported"`
	} `json:"program"`
	Scope          json.RawMessage `json:"scope"`
	ScopeSHA256    string          `json:"scope_sha256"`
	DocumentSHA256 string          `json:"document_sha256"`
	Error          string          `json:"error"`
}

func TestAuthorizationProgramParse(t *testing.T) {
	t.Parallel()
	h := New(Deps{}).Handler()
	parse := func(doc, format string) (int, parsedProgram) {
		rec := postForm(t, h, "/api/authorizations/program/parse", doc, map[string]string{"format": format})
		var out parsedProgram
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode %s: %v", rec.Body.String(), err)
		}
		return rec.Code, out
	}

	code, out := parse(programJSON, "neutral")
	if code != http.StatusOK || out.Program.Name != "Example Corp" || out.Program.Format != "neutral" || out.Program.ParserVersion != 1 ||
		len(out.Program.Unsupported) != 1 || !out.Program.Unsupported[0].InScope || len(out.DocumentSHA256) != 64 {
		t.Fatalf("parse = %d %+v", code, out)
	}
	// The digest is the one a signed statement over this scope carries.
	var scope struct {
		Hostnames []string `json:"hostnames"`
		Deny      struct {
			Hostnames []string `json:"hostnames"`
		} `json:"deny"`
	}
	_ = json.Unmarshal(out.Scope, &scope)
	if strings.Join(scope.Hostnames, ",") != ".example.com" || strings.Join(scope.Deny.Hostnames, ",") != "help.example.com" {
		t.Errorf("scope = %s", out.Scope)
	}
	if want := scopeDigestOf(t, out.Scope); out.ScopeSHA256 != want {
		t.Errorf("scope_sha256 = %s, want %s", out.ScopeSHA256, want)
	}

	apps := `{"format": "tester-harness-program", "version": 1, "program": {"name": "Apps", "in_scope": [{"type": "other", "value": "com.example.app"}]}}`
	if code, out := parse(apps, "neutral"); code != http.StatusUnprocessableEntity || out.Program.Name != "Apps" || len(out.Program.Unsupported) != 1 ||
		!strings.Contains(out.Error, "none of the program's in-scope assets") {
		t.Errorf("an app-only program = %d %+v", code, out)
	}
	for name, c := range map[string]struct{ doc, format, want string }{
		"no format":       {programJSON, "", "unknown program format"},
		"another format":  {programJSON, "spreadsheet", "hackerone-csv, neutral"},
		"the wrong one":   {programJSON, "hackerone-csv", "not a HackerOne scope export"},
		"not a program":   {"an agreement", "neutral", "not a program"},
		"no document":     {"", "neutral", "document file is required"},
		"a stray field":   {strings.Replace(programJSON, `"name"`, `"title": "x", "name"`, 1), "neutral", "unknown field"},
		"an unknown type": {strings.Replace(programJSON, `"type": "other"`, `"type": "app"`, 1), "neutral", "asset type"},
	} {
		if code, out := parse(c.doc, c.format); code != http.StatusBadRequest || !strings.Contains(out.Error, c.want) {
			t.Errorf("%s = %d %q, want 400 naming %q", name, code, out.Error, c.want)
		}
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/authorizations/program/parse", strings.NewReader("{}")))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("a non-multipart body = %d, want 400", rec.Code)
	}
	big := postForm(t, h, "/api/authorizations/program/parse", strings.Repeat("x", pgdb.MaxAuthorizationBytes+1), map[string]string{"format": "neutral"})
	if big.Code != http.StatusBadRequest {
		t.Errorf("an oversized document = %d, want 400", big.Code)
	}
}

func scopeDigestOf(t *testing.T, raw json.RawMessage) string {
	t.Helper()
	s, err := parseScopeField(raw)
	if err != nil || s == nil {
		t.Fatalf("scope %s: %v", raw, err)
	}
	d, _, err := pgdb.ScopeDigest(*s)
	if err != nil {
		t.Fatal(err)
	}
	return d
}
