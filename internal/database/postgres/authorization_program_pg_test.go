package postgres

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"tester-harness/internal/bounty"
	"tester-harness/internal/sandbox"
)

const programDoc = `{"format": "tester-harness-program", "version": 1, "program": {
  "name": "Example Corp",
  "in_scope": [{"type": "wildcard", "value": "*.example.com"}, {"type": "other", "value": "com.example.app"}],
  "out_of_scope": [{"type": "domain", "value": "help.example.com"}],
  "excluded_vulnerability_types": ["self-xss"],
  "prohibited": ["dos"]}}`

// programScope is the scope programDoc maps to.
func programScope(t *testing.T) sandbox.TargetScope {
	t.Helper()
	_, scope, err := bounty.Import(bounty.FormatNeutral, strings.NewReader(programDoc))
	if err != nil {
		t.Fatal(err)
	}
	return scope
}

func TestAuthorizationImportedProgram(t *testing.T) {
	t.Parallel()
	f := newAuthSignFixture(t)
	ctx := context.Background()
	scope := programScope(t)
	create := func(doc, format string, scope *sandbox.TargetScope) (Authorization, bool, error) {
		return f.auths.Create(ctx, CreateAuthorizationInput{Title: "Program", ClientName: "Example Corp",
			Document: []byte(doc), AttestedBy: "op", Scope: scope, ProgramFormat: format})
	}

	for name, c := range map[string]struct {
		doc, format string
		scope       *sandbox.TargetScope
		want        error
	}{
		"another scope":    {programDoc, bounty.FormatNeutral, &otherScope, ErrProgramScope},
		"no scope":         {programDoc, bounty.FormatNeutral, nil, ErrProgramScope},
		"not a program":    {"an agreement", bounty.FormatNeutral, &scope, bounty.ErrFormat},
		"an unknown kind":  {programDoc, "spreadsheet", &scope, bounty.ErrUnknownFormat},
		"the wrong format": {programDoc, bounty.FormatHackerOneCSV, &scope, bounty.ErrFormat},
	} {
		if _, _, err := create(c.doc, c.format, c.scope); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	if all, err := f.auths.List(ctx, 0); err != nil || len(all) != 0 {
		t.Fatalf("a refused import stored %d authorizations (%v)", len(all), err)
	}

	rec, created, err := create(programDoc, bounty.FormatNeutral, &scope)
	if err != nil || !created {
		t.Fatalf("import = %v, %v", created, err)
	}
	p := rec.Program
	if p == nil || p.Name != "Example Corp" || p.Format != bounty.FormatNeutral || p.ParserVersion != 1 ||
		len(p.Unsupported) != 1 || p.Excludes("Self_XSS") != "self-xss" || p.Prohibited[0] != bounty.ProhibitDoS ||
		rec.ScopeSource != ScopeFromUpload {
		t.Fatalf("imported = %+v", rec)
	}
	byID, _ := f.auths.Get(ctx, rec.ID)
	byDigest, _ := f.auths.GetByDigest(ctx, rec.DocumentSHA256)
	listed, _ := f.auths.List(ctx, 1)
	for name, got := range map[string]*bounty.Imported{"Get": byID.Program, "GetByDigest": byDigest.Program, "List": listed[0].Program} {
		if !reflect.DeepEqual(got, p) {
			t.Errorf("%s program = %+v, want %+v", name, got, p)
		}
	}
	again, created, err := create(programDoc, bounty.FormatNeutral, &scope)
	if err != nil || created || again.ID != rec.ID {
		t.Errorf("re-import = %d, %v, %v; want the same record", again.ID, created, err)
	}

	// The stored scope is the program's: an excluded subdomain of an in-scope
	// wildcard is refused.
	gate := rec.Scope.Scope()
	for target, allowed := range map[string]bool{"app.example.com": true, "help.example.com": false, "com.example.app": false} {
		if d := gate.Evaluate(sandbox.Request{Tool: "curl", Argv: []string{target}}); d.Allowed != allowed {
			t.Errorf("%s allowed = %v (%s), want %v", target, d.Allowed, d.Rule, allowed)
		}
	}

	// A signed import: the signature covers the document and the scope, and
	// the program is read from that document.
	doc := []byte(programDoc + "\n")
	from, until := authFrom, authUntil
	prep, err := f.auths.PrepareSignoff(ctx, PrepareAuthorizationSignoffInput{Operator: "alice", KeyID: f.keyID, Attestation: "accepted the program terms",
		DocumentSHA256: digestOf(doc), ClientName: "Example Corp", ValidFrom: &from, ValidUntil: &until, Scope: &scope})
	if err != nil {
		t.Fatal(err)
	}
	env := mustSign(t, f.priv, prep.Statement)
	signed, created, err := f.auths.Create(ctx, CreateAuthorizationInput{Title: "Program", ClientName: "Example Corp", Document: doc,
		ValidFrom: &from, ValidUntil: &until, Envelope: &env, RequireSignature: true, Scope: &scope, ProgramFormat: bounty.FormatNeutral})
	if err != nil || !created || signed.SignoffID == nil || signed.Program == nil || signed.Program.Name != "Example Corp" {
		t.Fatalf("signed import = %+v, %v, %v", signed, created, err)
	}

	// The schema holds a program to the scope recorded with it.
	_, err = f.pool.Exec(ctx, `INSERT INTO harness.authorizations
		(title, client_name, document, document_sha256, size_bytes, program, program_format, program_parser_version)
		VALUES ('x', 'x', 'x', 'unscoped-program', 1, '{}', 'neutral', 1)`)
	if err == nil || !strings.Contains(err.Error(), "authorizations_program_check") {
		t.Errorf("a program without its scope = %v, want the check to refuse it", err)
	}
}
