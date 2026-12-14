package httpapi

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/evidence"
	"tester-harness/internal/redact"
	"tester-harness/internal/testkit/pgtest"
)

func TestEvidenceRoutes(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newPGFixture(t)
	store, err := evidence.New(t.TempDir(), 0, redact.New(nil), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	png := append([]byte("\x89PNG\r\n\x1a\n"), 1, 2, 3)
	ref, err := store.PutBlob(png, evidence.MediaPNG)
	if err != nil {
		t.Fatal(err)
	}
	ix := pgdb.NewEvidenceIndex(f.pool)
	if err := ix.Record(ctx, pgdb.EvidenceBlob{SHA256: ref.SHA256, Bytes: ref.Bytes, MediaType: ref.MediaType},
		pgdb.EvidenceRef{EngagementID: f.eng.ID, Kind: pgdb.EvidenceKindReport, RefTable: pgdb.EvidenceRefEngagements, RefID: f.id}); err != nil {
		t.Fatal(err)
	}
	uncited, _ := store.PutString("written but never cited")
	deps := f.deps
	deps.EvidenceIndex, deps.Evidence = ix, store
	h := New(deps).Handler()

	list := get(h, "/api/engagements/"+f.id+"/evidence")
	if it := decode[items](t, list); len(it.Items) != 1 || it.Items[0]["sha256"] != ref.SHA256 || it.Items[0]["media_type"] != evidence.MediaPNG {
		t.Errorf("list = %s", list.Body.String())
	}

	rec := get(h, "/api/evidence/"+ref.SHA256)
	if rec.Code != http.StatusOK || rec.Body.String() != string(png) {
		t.Fatalf("blob = %d (%d bytes)", rec.Code, rec.Body.Len())
	}
	for k, want := range map[string]string{
		"Content-Type":            evidence.MediaPNG,
		"X-Content-Type-Options":  "nosniff",
		"Content-Security-Policy": "sandbox; default-src 'none'",
	} {
		if got := rec.Header().Get(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.HasPrefix(cd, "attachment") {
		t.Errorf("Content-Disposition = %q, want an attachment", cd)
	}

	for path, want := range map[string]int{
		"/api/evidence/" + uncited.SHA256:          http.StatusNotFound,
		"/api/evidence/" + strings.Repeat("0", 64): http.StatusNotFound,
		"/api/evidence/not-a-digest":               http.StatusBadRequest,
		"/api/engagements/x/evidence":              http.StatusBadRequest,
	} {
		if got := get(h, path).Code; got != want {
			t.Errorf("GET %s = %d, want %d", path, got, want)
		}
	}

	// A cited blob whose file was pruned answers 404 too.
	if _, err := store.Prune(evidence.PruneOptions{MaxAge: 1}); err != nil {
		t.Fatal(err)
	}
	if got := get(h, "/api/evidence/"+ref.SHA256).Code; got != http.StatusNotFound {
		t.Errorf("pruned blob = %d, want 404", got)
	}

	bare := New(f.deps).Handler()
	for _, path := range []string{"/api/engagements/" + f.id + "/evidence", "/api/evidence/" + ref.SHA256} {
		if got := get(bare, path).Code; got != http.StatusServiceUnavailable {
			t.Errorf("GET %s without the evidence stores = %d, want 503", path, got)
		}
	}
	cp, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	cp.Close()
	closed := deps
	closed.EvidenceIndex = pgdb.NewEvidenceIndex(cp)
	ch := New(closed).Handler()
	for _, path := range []string{"/api/engagements/" + f.id + "/evidence", "/api/evidence/" + ref.SHA256} {
		if got := get(ch, path).Code; got != http.StatusInternalServerError {
			t.Errorf("GET %s on a closed pool = %d, want 500", path, got)
		}
	}
}
