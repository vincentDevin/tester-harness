package postgres

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"tester-harness/internal/sandbox"
)

var (
	testScope  = sandbox.TargetScope{CIDRs: []string{"192.0.2.0/24"}, Hostnames: []string{".example.com"}, Deny: &sandbox.Targets{Hostnames: []string{"admin.example.com"}}}
	otherScope = sandbox.TargetScope{CIDRs: []string{"198.51.100.0/24"}}
)

func TestScopeDigestIsCanonical(t *testing.T) {
	t.Parallel()
	a, _, err := ScopeDigest(testScope)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := sandbox.ParseTargetScope([]byte(`{"deny":{"hostnames":["admin.example.com"]},"hostnames":[".example.com"],"cidrs":["192.0.2.0/24"],"url_globs":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	b, _, _ := ScopeDigest(parsed)
	if a != b || len(a) != 64 {
		t.Errorf("digests %s / %s: key order or an empty list changed the digest", a, b)
	}
	if c, _, _ := ScopeDigest(otherScope); c == a {
		t.Error("different scopes share a digest")
	}
}

func TestAuthorizationScopeAtUpload(t *testing.T) {
	t.Parallel()
	f := newAuthSignFixture(t)
	ctx := context.Background()

	typed, _, err := f.auths.Create(ctx, CreateAuthorizationInput{Title: "SOW", ClientName: "Acme", Document: []byte("typed"), AttestedBy: "op", Scope: &testScope})
	if err != nil || !typed.MachineChecked() || typed.ScopeSource != ScopeFromUpload || typed.ScopeAttestedBy != "op" ||
		typed.ScopeRecordedAt == nil || typed.ScopeSignoffID != nil || len(typed.ScopeSHA256) != 64 {
		t.Fatalf("typed upload with scope = %+v, %v", typed, err)
	}
	if got, err := f.auths.Get(ctx, typed.ID); err != nil || got.Scope == nil || got.Scope.Deny == nil || got.Scope.CIDRs[0] != "192.0.2.0/24" {
		t.Errorf("Get = %+v, %v", got.Scope, err)
	}
	none, _, err := f.auths.Create(ctx, CreateAuthorizationInput{Title: "SOW", ClientName: "Acme", Document: []byte("unscoped"), AttestedBy: "op"})
	if err != nil || none.MachineChecked() || none.ScopeSource != "" || none.ScopeAttestedBy != "" || none.ScopeRecordedAt != nil {
		t.Errorf("upload without scope = %+v, %v", none, err)
	}

	// A signed upload covers the scope: the same scope verifies, another is stale.
	doc := []byte("%PDF scoped agreement")
	from, until := authFrom, authUntil
	p, err := f.auths.PrepareSignoff(ctx, PrepareAuthorizationSignoffInput{
		Operator: "alice", KeyID: f.keyID, Attestation: "checked", DocumentSHA256: digestOf(doc), ClientName: "Acme", ValidFrom: &from, ValidUntil: &until, Scope: &testScope,
	})
	if err != nil || !strings.Contains(string(p.Canonical), `"scope_sha256":"`+typed.ScopeSHA256+`"`) {
		t.Fatalf("prepare with scope = %s, %v", p.Canonical, err)
	}
	env := mustSign(t, f.priv, p.Statement)
	upload := func(scope *sandbox.TargetScope) (Authorization, bool, error) {
		return f.auths.Create(ctx, CreateAuthorizationInput{Title: "MSA", ClientName: "Acme", Document: doc,
			ValidFrom: &from, ValidUntil: &until, Envelope: &env, RequireSignature: true, Scope: scope})
	}
	for name, scope := range map[string]*sandbox.TargetScope{"another scope": &otherScope, "no scope": nil} {
		if _, _, err := upload(scope); !errors.Is(err, ErrSignoffStale) || !strings.Contains(err.Error(), "ScopeSHA256:") {
			t.Errorf("%s under a scoped signature = %v, want stale on scope_sha256", name, err)
		}
	}
	rec, created, err := upload(&testScope)
	if err != nil || !created || rec.ScopeSource != ScopeFromUpload || rec.ScopeAttestedBy != "alice" || rec.ScopeSHA256 != typed.ScopeSHA256 {
		t.Fatalf("signed upload with scope = %+v, %v, %v", rec, created, err)
	}
	s := NewSignoffs(f.pool)
	if v := verifyOK(t, s, *rec.SignoffID); !v.Valid {
		t.Fatalf("scoped authorization replay = %v", v.Failed())
	}
	if _, err := f.pool.Exec(ctx, `UPDATE harness.authorizations SET scope = '{"cidrs":["0.0.0.0/0"]}' WHERE id = $1`, rec.ID); err != nil {
		t.Fatal(err)
	}
	if v := verifyOK(t, s, *rec.SignoffID); !slices.Equal(v.Failed(), []string{CheckSubject}) || !strings.Contains(v.Checks[5].Detail, "scope_sha256") {
		t.Errorf("after widening the stored scope: failed %v, %q", v.Failed(), v.Checks[5].Detail)
	}
	if _, err := f.pool.Exec(ctx, `UPDATE harness.authorizations SET scope = '{"cidrs":["nope"]}' WHERE id = $1`, rec.ID); err != nil {
		t.Fatal(err)
	}
	if v := verifyOK(t, s, *rec.SignoffID); !slices.Equal(v.Failed(), []string{CheckSubject}) {
		t.Errorf("an unreadable stored scope: failed %v", v.Failed())
	}
}

func TestAuthorizationLateScope(t *testing.T) {
	t.Parallel()
	f := newAuthSignFixture(t)
	ctx := context.Background()
	doc := []byte("%PDF signed without a scope")
	env := mustSign(t, f.priv, f.prepared(t, doc).Statement)
	rec, _, err := f.create(doc, "Acme", &env)
	if err != nil || rec.MachineChecked() {
		t.Fatalf("unscoped signed upload = %+v, %v", rec, err)
	}

	record := func(in RecordScopeInput) (Authorization, error) {
		in.AuthorizationID = rec.ID
		return f.auths.RecordScope(ctx, in)
	}
	if _, err := record(RecordScopeInput{Scope: testScope, AttestedBy: "op", RequireSignature: true}); !errors.Is(err, ErrSignoffRefused) {
		t.Errorf("typed late scope under RequireSignature = %v", err)
	}
	if _, err := record(RecordScopeInput{Scope: testScope}); err == nil || !strings.Contains(err.Error(), "attested_by") {
		t.Errorf("late scope with nobody attesting = %v", err)
	}
	if _, err := f.auths.RecordScope(ctx, RecordScopeInput{AuthorizationID: 1 << 40, Scope: testScope, AttestedBy: "op"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown authorization = %v", err)
	}

	p, err := f.auths.PrepareScope(ctx, PrepareScopeInput{AuthorizationID: rec.ID, Operator: "alice", KeyID: f.keyID, Attestation: "scope from schedule A", Scope: testScope})
	if err != nil || p.Statement.Kind != SignoffKindAuthorizationScope || !strings.Contains(p.Summary, "Scope of authorization") {
		t.Fatalf("PrepareScope = %+v, %v", p, err)
	}
	scopeEnv := mustSign(t, f.priv, p.Statement)
	if _, err := record(RecordScopeInput{Scope: otherScope, Envelope: &scopeEnv}); !errors.Is(err, ErrSignoffStale) {
		t.Errorf("late scope differing from the signed one = %v", err)
	}
	out, err := record(RecordScopeInput{Scope: testScope, Envelope: &scopeEnv})
	if err != nil || out.ScopeSource != ScopeFromLate || out.ScopeAttestedBy != "alice" || out.ScopeSignoffID == nil || !out.MachineChecked() {
		t.Fatalf("signed late scope = %+v, %v", out, err)
	}
	if _, err := record(RecordScopeInput{Scope: otherScope, AttestedBy: "op"}); !errors.Is(err, ErrScopeRecorded) {
		t.Errorf("second scope = %v, want ErrScopeRecorded", err)
	}
	if _, err := f.auths.PrepareScope(ctx, PrepareScopeInput{AuthorizationID: rec.ID, Operator: "alice", KeyID: f.keyID, Attestation: "x", Scope: otherScope}); !errors.Is(err, ErrScopeRecorded) {
		t.Errorf("prepare a second scope = %v", err)
	}

	s := NewSignoffs(f.pool)
	if v := verifyOK(t, s, *out.SignoffID); !v.Valid {
		t.Errorf("the upload's attestation after a late scope = %v; a late scope is not part of it", v.Failed())
	}
	if v := verifyOK(t, s, *out.ScopeSignoffID); !v.Valid || v.Kind != SignoffKindAuthorizationScope {
		t.Fatalf("late scope replay = %+v", v)
	}
	if _, err := f.pool.Exec(ctx, `UPDATE harness.authorizations SET scope = '{"cidrs":["0.0.0.0/0"]}' WHERE id = $1`, rec.ID); err != nil {
		t.Fatal(err)
	}
	if v := verifyOK(t, s, *out.ScopeSignoffID); !slices.Equal(v.Failed(), []string{CheckSubject}) {
		t.Errorf("after widening a late scope: failed %v", v.Failed())
	}
	if _, err := f.pool.Exec(ctx, `UPDATE harness.authorizations SET scope = NULL, scope_source = '', scope_signoff_id = NULL WHERE id = $1`, rec.ID); err != nil {
		t.Fatal(err)
	}
	if v := verifyOK(t, s, *out.ScopeSignoffID); !slices.Equal(v.Failed(), []string{CheckSubject}) {
		t.Errorf("after unlinking a late scope: failed %v", v.Failed())
	}

	// A typed late scope on an unsigned authorization.
	typed, _, err := f.auths.Create(ctx, CreateAuthorizationInput{Title: "SOW", ClientName: "Acme", Document: []byte("typed late"), AttestedBy: "op"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := f.auths.RecordScope(ctx, RecordScopeInput{AuthorizationID: typed.ID, Scope: testScope, AttestedBy: " bob "})
	if err != nil || got.ScopeSource != ScopeFromLate || got.ScopeAttestedBy != "bob" || got.ScopeSignoffID != nil {
		t.Errorf("typed late scope = %+v, %v", got, err)
	}
}

func TestAuthorizationScopeNilStore(t *testing.T) {
	t.Parallel()
	var s *Authorizations
	if _, err := s.PrepareScope(context.Background(), PrepareScopeInput{}); err == nil {
		t.Error("nil store PrepareScope")
	}
	if _, err := s.RecordScope(context.Background(), RecordScopeInput{}); err == nil {
		t.Error("nil store RecordScope")
	}
}
