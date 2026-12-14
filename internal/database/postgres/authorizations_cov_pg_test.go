package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestAuthorizationsNilAndClosed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	if NewAuthorizations(nil) != nil {
		t.Error("NewAuthorizations(nil) should be nil")
	}
	var s *Authorizations
	if _, _, err := s.Create(ctx, CreateAuthorizationInput{}); err == nil {
		t.Error("Create nil")
	}
	if _, err := s.Get(ctx, 1); err == nil {
		t.Error("Get nil")
	}
	if _, err := s.GetByDigest(ctx, "d"); err == nil {
		t.Error("GetByDigest nil")
	}
	if _, _, _, err := s.Document(ctx, 1); err == nil {
		t.Error("Document nil")
	}
	if _, err := s.List(ctx, 0); err == nil {
		t.Error("List nil")
	}
	if _, err := s.ForEngagement(ctx, 1); err == nil {
		t.Error("ForEngagement nil")
	}

	c := NewAuthorizations(covbClosedPool(t))
	in := CreateAuthorizationInput{Title: "t", ClientName: "c", Document: []byte("x"), AttestedBy: "op"}
	if _, _, err := c.Create(ctx, in); err == nil {
		t.Error("Create closed")
	}
	if _, err := c.Get(ctx, 1); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("Get closed = %v", err)
	}
	if _, err := c.GetByDigest(ctx, "d"); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("GetByDigest closed = %v", err)
	}
	if _, _, _, err := c.Document(ctx, 1); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("Document closed = %v", err)
	}
	if _, err := c.List(ctx, 0); err == nil {
		t.Error("List closed")
	}
	if _, err := c.ForEngagement(ctx, 1); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("ForEngagement closed = %v", err)
	}
}

func TestAuthorizationsCreateValidation(t *testing.T) {
	t.Parallel()
	s := newAuthStore(t)
	ctx := context.Background()
	ok := CreateAuthorizationInput{Title: "t", ClientName: "c", Document: []byte("doc"), AttestedBy: "op"}
	from := time.Now()
	until := from.Add(-time.Hour)

	for want, mut := range map[string]func(*CreateAuthorizationInput){
		"title is required":       func(in *CreateAuthorizationInput) { in.Title = " " },
		"client_name is required": func(in *CreateAuthorizationInput) { in.ClientName = "" },
		"attested_by is required": func(in *CreateAuthorizationInput) { in.AttestedBy = " " },
		"document is required":    func(in *CreateAuthorizationInput) { in.Document = nil },
		"over the":                func(in *CreateAuthorizationInput) { in.Document = make([]byte, MaxAuthorizationBytes+1) },
		"valid_from must be":      func(in *CreateAuthorizationInput) { in.ValidFrom, in.ValidUntil = &from, &until },
	} {
		in := ok
		mut(&in)
		if _, _, err := s.Create(ctx, in); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Create(%s) = %v", want, err)
		}
	}
}

func TestAuthorizationsReadPaths(t *testing.T) {
	t.Parallel()
	pool, store, eng := covbEngagement(t, "authread")
	s := NewAuthorizations(pool)
	ctx := context.Background()

	from := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	until := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	a1, created, err := s.Create(ctx, CreateAuthorizationInput{
		Title: "one", ClientName: "Example Corp", Document: []byte("doc one"), AttestedBy: "op",
		ValidFrom: &from, ValidUntil: &until, ScopeSummary: "web", Attestation: "reviewed",
	})
	if err != nil || !created {
		t.Fatalf("Create = %v %v", created, err)
	}
	if a1.ContentType != "application/octet-stream" || a1.ScopeSummary != "web" || a1.Attestation != "reviewed" || !a1.Attested() {
		t.Errorf("a1 = %+v", a1)
	}
	a2, _, err := s.Create(ctx, CreateAuthorizationInput{Title: "two", ClientName: "Example Corp", Document: []byte("doc two"), AttestedBy: "op"})
	if err != nil {
		t.Fatal(err)
	}

	got, err := s.Get(ctx, a1.ID)
	if err != nil || got.DocumentSHA256 != a1.DocumentSHA256 {
		t.Errorf("Get = %+v %v", got, err)
	}
	if _, err := s.Get(ctx, 424242); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get missing = %v", err)
	}
	if _, err := s.GetByDigest(ctx, "00"); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetByDigest missing = %v", err)
	}
	if byD, err := s.GetByDigest(ctx, a2.DocumentSHA256); err != nil || byD.ID != a2.ID {
		t.Errorf("GetByDigest = %+v %v", byD, err)
	}
	if _, _, _, err := s.Document(ctx, 424242); !errors.Is(err, ErrNotFound) {
		t.Errorf("Document missing = %v", err)
	}

	list, err := s.List(ctx, 0)
	if err != nil || len(list) != 2 || list[0].ID != a2.ID {
		t.Errorf("List = %+v %v", list, err)
	}
	if l, _ := s.List(ctx, 1); len(l) != 1 {
		t.Errorf("limited = %d", len(l))
	}

	if _, err := s.ForEngagement(ctx, eng.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("ForEngagement unlinked = %v", err)
	}
	if _, _, err := store.SetAuthorization(ctx, eng.ID, a1.ID, nil); err != nil {
		t.Fatal(err)
	}
	if f, err := s.ForEngagement(ctx, eng.ID); err != nil || f.ID != a1.ID {
		t.Errorf("ForEngagement = %+v %v", f, err)
	}

	// Tampering with the stored bytes is detected on read.
	if _, err := pool.Exec(ctx, `UPDATE harness.authorizations SET document = '\x6261'::bytea WHERE id = $1`, a2.ID); err != nil {
		t.Fatalf("tamper update: %v", err)
	}
	if _, _, _, err := s.Document(ctx, a2.ID); err == nil || !strings.Contains(err.Error(), "integrity check") {
		t.Errorf("tampered Document = %v", err)
	}
}

func TestAuthorizationCoversAtWindows(t *testing.T) {
	t.Parallel()
	now := time.Now()
	past, future := now.Add(-time.Hour), now.Add(time.Hour)
	if ok, why := (Authorization{ID: 1}).CoversAt(now); ok || !strings.Contains(why, "not been attested") {
		t.Errorf("unattested = %v %q", ok, why)
	}
	a := Authorization{ID: 2, AttestedBy: "op", ValidFrom: &future}
	if ok, why := a.CoversAt(now); ok || !strings.Contains(why, "does not begin") {
		t.Errorf("early = %v %q", ok, why)
	}
	a = Authorization{ID: 3, AttestedBy: "op", ValidUntil: &past}
	if ok, why := a.CoversAt(now); ok || !strings.Contains(why, "expired") {
		t.Errorf("expired = %v %q", ok, why)
	}
	a = Authorization{ID: 4, AttestedBy: "op", ValidFrom: &past, ValidUntil: &future}
	if ok, why := a.CoversAt(now); !ok || why != "" {
		t.Errorf("covered = %v %q", ok, why)
	}
}
