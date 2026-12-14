package httpapi

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"tester-harness/internal/events"
	"tester-harness/internal/roe"
)

func TestAuthorizationSaveImportedProgram(t *testing.T) {
	t.Parallel()
	f := newAuthzFixture(t)
	parsed := postForm(t, f.h, "/api/authorizations/program/parse", programJSON, map[string]string{"format": "neutral"})
	var p parsedProgram
	if err := json.Unmarshal(parsed.Body.Bytes(), &p); err != nil || parsed.Code != http.StatusOK {
		t.Fatalf("parse = %d %s", parsed.Code, parsed.Body.String())
	}
	save := func(scope string) (int, string) {
		rec := postForm(t, f.h, "/api/authorizations", programJSON, map[string]string{
			"title": "Example Corp program", "client_name": "Example Corp", "attested_by": "alice",
			"attestation": "accepted the program terms", "program_format": "neutral", "scope": scope,
		})
		return rec.Code, rec.Body.String()
	}

	if code, body := save(`{"hostnames": [".example.com"]}`); code != http.StatusBadRequest || !strings.Contains(body, "mapped scope") {
		t.Errorf("another scope = %d %s, want 400", code, body)
	}
	if code, body := save(""); code != http.StatusBadRequest || !strings.Contains(body, "mapped scope") {
		t.Errorf("no scope = %d %s, want 400", code, body)
	}

	code, body := save(string(p.Scope))
	if code != http.StatusCreated {
		t.Fatalf("save = %d %s", code, body)
	}
	var v authorizationView
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		t.Fatal(err)
	}
	if v.Program == nil || v.Program.Name != "Example Corp" || v.Program.Excludes("self-xss") == "" || v.ScopeSHA256 != p.ScopeSHA256 ||
		v.DocumentSHA256 != p.DocumentSHA256 || !v.MachineChecked {
		t.Fatalf("saved = %+v", v)
	}
	if rec := get(f.h, "/api/authorizations"); !strings.Contains(rec.Body.String(), `"program":{"name":"Example Corp"`) {
		t.Errorf("list = %s", rec.Body.String())
	}

	// It suggests Rules of Engagement from the program: its scope, a rule for
	// each prohibition and its terms in the narrative. It stores nothing.
	rec := get(f.h, "/api/authorizations/"+strconv.FormatInt(v.ID, 10)+"/program/roe")
	var sug struct {
		Document  json.RawMessage `json:"document"`
		Narrative string          `json:"narrative"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &sug); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("suggestion = %d %s", rec.Code, rec.Body.String())
	}
	doc, err := roe.Parse(sug.Document)
	if err != nil || !strings.Contains(string(doc.Scope), "help.example.com") || len(doc.Tools) != 4 || doc.Tools[0].Pattern != "hydra" ||
		!strings.Contains(sug.Narrative, "excludes:\n- self-xss") {
		t.Errorf("suggestion = %+v, %q, %v", doc, sug.Narrative, err)
	}
	plain := f.upload(t, "signed letter", letterFields("alice"))
	for path, want := range map[string]int{
		"/api/authorizations/" + strconv.FormatInt(decodeView(t, plain).ID, 10) + "/program/roe": http.StatusUnprocessableEntity,
		"/api/authorizations/999999/program/roe":                                                 http.StatusNotFound,
		"/api/authorizations/x/program/roe":                                                      http.StatusBadRequest,
	} {
		if rec := get(f.h, path); rec.Code != want {
			t.Errorf("GET %s = %d %s, want %d", path, rec.Code, rec.Body.String(), want)
		}
	}

	evs := f.bus.Recent(events.Filter{Type: events.TypeAuthorizationRecorded})
	if len(evs) != 2 || evs[0].Payload["program_format"] != "neutral" || evs[0].Payload["program_parser_version"] != 1 {
		t.Errorf("authorization_recorded = %+v", evs)
	}
}
