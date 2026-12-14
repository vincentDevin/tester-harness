package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"
)

func newAuthStore(t *testing.T) *Authorizations {
	t.Helper()
	return NewAuthorizations(newTestPool(t))
}

func TestAuthorizationHashesTheDocumentVerbatim(t *testing.T) {
	t.Parallel()
	store := newAuthStore(t)
	ctx := context.Background()

	// Content that the evidence redactor WOULD scrub. A legal document must be
	// stored and hashed exactly as signed: redacting it would mean the digest
	// identifies something other than what the client put their name to.
	doc := []byte("AUTHORIZATION LETTER\npassword=hunter2\nSigned: Example Corp\n")
	want := sha256.Sum256(doc)

	rec, _, err := store.Create(ctx, CreateAuthorizationInput{
		Title: "Q1 test", ClientName: "Example Corp", Document: doc,
		Filename: "auth.txt", ContentType: "text/plain", AttestedBy: "alice",
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if rec.DocumentSHA256 != hex.EncodeToString(want[:]) {
		t.Fatalf("digest = %s, want the hash of the exact bytes supplied", rec.DocumentSHA256)
	}
	if rec.SizeBytes != int64(len(doc)) {
		t.Errorf("size = %d, want %d", rec.SizeBytes, len(doc))
	}

	got, contentType, filename, err := store.Document(ctx, rec.ID)
	if err != nil {
		t.Fatalf("Document: %v", err)
	}
	if !bytes.Equal(got, doc) {
		t.Fatal("the stored document is not byte-identical to what was supplied")
	}
	if !bytes.Contains(got, []byte("password=hunter2")) {
		t.Error("the document was redacted; its digest no longer identifies the signed original")
	}
	if contentType != "text/plain" || filename != "auth.txt" {
		t.Errorf("metadata = %q/%q", contentType, filename)
	}
}

// The same signed letter is one authorization however many times it is sent.
func TestAuthorizationReuploadReturnsTheSameRecord(t *testing.T) {
	t.Parallel()
	store := newAuthStore(t)
	ctx := context.Background()
	doc := []byte("the letter")

	first, created, err := store.Create(ctx, CreateAuthorizationInput{
		Title: "Q1", ClientName: "Example Corp", Document: doc, AttestedBy: "alice",
	})
	if err != nil || !created {
		t.Fatalf("Create = created %v, %v; want a new record", created, err)
	}

	second, created, err := store.Create(ctx, CreateAuthorizationInput{
		Title: "Q1 again", ClientName: "Example Corp", Document: doc, AttestedBy: "someone-else",
	})
	if err != nil {
		t.Fatalf("re-Create: %v", err)
	}
	if created {
		t.Error("re-upload reported a new record")
	}
	if second.ID != first.ID {
		t.Fatalf("re-upload created record %d, want the existing %d", second.ID, first.ID)
	}
	if second.Title != "Q1" || second.AttestedBy != "alice" {
		t.Errorf("re-upload changed the record to %q / %q; the original details must be kept", second.Title, second.AttestedBy)
	}

	all, err := store.List(ctx, 0)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(all) != 1 {
		t.Fatalf("store holds %d authorizations for one document, want 1", len(all))
	}
}

// Recording is attestation: the operator who stores the document vouches for it.
func TestCreateRecordsTheAttestation(t *testing.T) {
	t.Parallel()
	store := newAuthStore(t)
	ctx := context.Background()

	rec, _, err := store.Create(ctx, CreateAuthorizationInput{
		Title: "Q1", ClientName: "Example Corp", Document: []byte("letter"),
		AttestedBy: "  alice  ", Attestation: "verified the signature with the client",
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if rec.AttestedBy != "alice" || rec.AttestedAt == nil {
		t.Fatalf("attestation = %q at %v, want alice with a timestamp", rec.AttestedBy, rec.AttestedAt)
	}
	if rec.Attestation != "verified the signature with the client" {
		t.Errorf("statement = %q", rec.Attestation)
	}
	if ok, why := rec.CoversAt(time.Now()); !ok {
		t.Errorf("an attested, open-ended authorization does not cover now: %s", why)
	}

	// A record with no attester (only reachable by writing the table directly)
	// covers nothing.
	if ok, why := (Authorization{ID: 7}).CoversAt(time.Now()); ok {
		t.Fatal("an unattested record covers an engagement")
	} else if !strings.Contains(why, "not been attested") {
		t.Errorf("reason = %q, want an attestation complaint", why)
	}
}

func TestAuthorizationValidityWindow(t *testing.T) {
	t.Parallel()
	store := newAuthStore(t)
	ctx := context.Background()
	from := time.Now().Add(24 * time.Hour)
	until := time.Now().Add(48 * time.Hour)

	rec, _, err := store.Create(ctx, CreateAuthorizationInput{
		Title: "Future window", ClientName: "Example Corp", Document: []byte("future"),
		ValidFrom: &from, ValidUntil: &until, AttestedBy: "alice",
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	if ok, why := rec.CoversAt(time.Now()); ok {
		t.Error("an authorization covers testing before it begins")
	} else if !strings.Contains(why, "does not begin until") {
		t.Errorf("reason = %q", why)
	}
	if ok, _ := rec.CoversAt(from.Add(time.Hour)); !ok {
		t.Error("an authorization does not cover a time inside its window")
	}
	if ok, why := rec.CoversAt(until.Add(time.Hour)); ok {
		t.Error("an expired authorization still covers testing")
	} else if !strings.Contains(why, "expired") {
		t.Errorf("reason = %q", why)
	}

	// Inverted windows are refused at creation.
	if _, _, err := store.Create(ctx, CreateAuthorizationInput{
		Title: "Backwards", ClientName: "Example Corp", Document: []byte("backwards"),
		ValidFrom: &until, ValidUntil: &from, AttestedBy: "alice",
	}); err == nil {
		t.Error("accepted a window that ends before it starts")
	}
}

func TestAuthorizationCreateValidation(t *testing.T) {
	t.Parallel()
	store := newAuthStore(t)
	ctx := context.Background()
	base := CreateAuthorizationInput{Title: "T", ClientName: "C", Document: []byte("d"), AttestedBy: "alice"}

	for name, mutate := range map[string]func(*CreateAuthorizationInput){
		"no title":    func(i *CreateAuthorizationInput) { i.Title = "" },
		"no client":   func(i *CreateAuthorizationInput) { i.ClientName = "" },
		"no attester": func(i *CreateAuthorizationInput) { i.AttestedBy = "  " },
		"no document": func(i *CreateAuthorizationInput) { i.Document = nil },
		"oversize":    func(i *CreateAuthorizationInput) { i.Document = make([]byte, MaxAuthorizationBytes+1) },
	} {
		in := base
		mutate(&in)
		if _, _, err := store.Create(ctx, in); err == nil {
			t.Errorf("%s: Create succeeded, want rejection", name)
		}
	}
}

// The integrity check is the point of the record: a claim never verified is not
// evidence of anything.
func TestDocumentIntegrityIsVerifiedOnRead(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	store := NewAuthorizations(pool)
	ctx := context.Background()

	rec, _, err := store.Create(ctx, CreateAuthorizationInput{
		Title: "Q1", ClientName: "Example Corp", Document: []byte("the original letter"), AttestedBy: "alice",
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, _, _, err := store.Document(ctx, rec.ID); err != nil {
		t.Fatalf("Document: %v", err)
	}

	// Tamper with the stored bytes, leaving the recorded digest alone.
	if _, err := pool.Exec(ctx,
		`UPDATE harness.authorizations SET document = $2 WHERE id = $1`,
		rec.ID, []byte("a substituted letter")); err != nil {
		t.Fatalf("tamper: %v", err)
	}

	_, _, _, err = store.Document(ctx, rec.ID)
	if err == nil {
		t.Fatal("a tampered document was served as genuine")
	}
	if !strings.Contains(err.Error(), "integrity check") {
		t.Errorf("error = %v, want an integrity complaint", err)
	}
}

func TestForEngagementBinding(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	store := NewAuthorizations(pool)
	engStore := NewEngagements(pool)
	engStore.SetTargets(NewTargets(pool))
	ctx := context.Background()

	auth, _, err := store.Create(ctx, CreateAuthorizationInput{
		Title: "Q1", ClientName: "Example Corp", Document: []byte("letter"), AttestedBy: "alice",
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	eng, err := engStore.Start(ctx, Engagement{
		Name: "b4-bound", Target: "b4.example.com", Scope: []byte(`{}`),
		AuthorizationID: &auth.ID,
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if eng.AuthorizationID == nil || *eng.AuthorizationID != auth.ID {
		t.Fatalf("engagement authorization = %v, want %d", eng.AuthorizationID, auth.ID)
	}

	got, err := store.ForEngagement(ctx, eng.ID)
	if err != nil {
		t.Fatalf("ForEngagement: %v", err)
	}
	if got.ID != auth.ID {
		t.Errorf("ForEngagement returned %d, want %d", got.ID, auth.ID)
	}

	// An engagement with no authorization reports not-found rather than a
	// zero-valued record that would read as "authorized by nobody".
	bare, err := engStore.Start(ctx, Engagement{Name: "b4-bare", Target: "bare.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatalf("Start bare: %v", err)
	}
	if _, err := store.ForEngagement(ctx, bare.ID); err == nil {
		t.Error("an unauthorized engagement returned an authorization")
	}

	// And it round-trips through a normal read.
	reread, err := engStore.Get(ctx, eng.ID)
	if err != nil {
		t.Fatalf("Get engagement: %v", err)
	}
	if reread.AuthorizationID == nil || *reread.AuthorizationID != auth.ID {
		t.Errorf("re-read engagement authorization = %v, want %d", reread.AuthorizationID, auth.ID)
	}
}

func TestSetAuthorization(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	store := NewAuthorizations(pool)
	engStore := NewEngagements(pool)
	engStore.SetTargets(NewTargets(pool))
	ctx := context.Background()

	create := func(doc string) Authorization {
		t.Helper()
		a, _, err := store.Create(ctx, CreateAuthorizationInput{
			Title: doc, ClientName: "Example Corp", Document: []byte(doc), AttestedBy: "alice",
		})
		if err != nil {
			t.Fatalf("Create %s: %v", doc, err)
		}
		return a
	}
	first, second := create("first letter"), create("second letter")

	eng, err := engStore.Start(ctx, Engagement{Name: "attach", Target: "attach.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	got, previous, err := engStore.SetAuthorization(ctx, eng.ID, first.ID, nil)
	if err != nil {
		t.Fatalf("SetAuthorization: %v", err)
	}
	if previous != nil || got.AuthorizationID == nil || *got.AuthorizationID != first.ID {
		t.Fatalf("attach = %v (previous %v), want %d with no previous", got.AuthorizationID, previous, first.ID)
	}

	got, previous, err = engStore.SetAuthorization(ctx, eng.ID, second.ID, nil)
	if err != nil {
		t.Fatalf("replace: %v", err)
	}
	if previous == nil || *previous != first.ID || *got.AuthorizationID != second.ID {
		t.Fatalf("replace = %v (previous %v), want %d replacing %d", got.AuthorizationID, previous, second.ID, first.ID)
	}

	if _, _, err := engStore.SetAuthorization(ctx, eng.ID+1000, first.ID, nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown engagement: err = %v, want ErrNotFound", err)
	}

	// Work already done cannot be authorized after the fact.
	if _, err := engStore.Finish(ctx, eng.ID, "complete", nil); err != nil {
		t.Fatalf("Finish: %v", err)
	}
	if _, _, err := engStore.SetAuthorization(ctx, eng.ID, first.ID, nil); !errors.Is(err, ErrNotInProgress) {
		t.Errorf("finished engagement: err = %v, want ErrNotInProgress", err)
	}
	reread, err := engStore.Get(ctx, eng.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if *reread.AuthorizationID != second.ID {
		t.Errorf("a refused attach changed the authorization to %d", *reread.AuthorizationID)
	}
}
