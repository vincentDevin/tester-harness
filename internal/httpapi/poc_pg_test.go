package httpapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/evidence"
	"tester-harness/internal/redact"
	"tester-harness/internal/testkit/pgtest"
	"tester-harness/internal/testkit/signofftest"
)

func newPoCAPI(t *testing.T) (h http.Handler, pool *pgdb.Pool, eng *pgdb.Engagements, pocs *pgdb.PoCArtifacts, bus *events.MemBus) {
	t.Helper()
	dsn := pgtest.Acquire(t)
	ctx := context.Background()
	pool, err := pgdb.New(ctx, dsn, zap.NewNop())
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	t.Cleanup(pool.Close)
	eng = pgdb.NewEngagements(pool)
	eng.SetTargets(pgdb.NewTargets(pool))
	pocs = pgdb.NewPoCArtifacts(pool)
	bus = events.NewMemBusWithDrain(nil, 32, events.DrainConfig{}, zap.NewNop())
	h = New(Deps{Engagements: eng, PoCs: pocs, Bus: bus, Loc: time.UTC}).Handler()
	return h, pool, eng, pocs, bus
}

func TestPoCReviewAPI(t *testing.T) {
	t.Parallel()
	h, pool, eng, pocs, bus := newPoCAPI(t)
	ctx := context.Background()
	e, err := eng.Start(ctx, pgdb.Engagement{Name: "poc-api", Target: "app.example.com", Status: pgdb.EngagementInProgress})
	if err != nil {
		t.Fatal(err)
	}
	draft, err := pocs.Draft(ctx, pgdb.DraftPoCInput{
		EngagementID: e.ID, Language: pgdb.PoCLanguagePython, Body: "print('poc')",
		CVEID: "CVE-2021-44228", DraftedBy: "agent:conn-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	submitted, err := pocs.Submit(ctx, draft.ID, e.ID)
	if err != nil {
		t.Fatal(err)
	}
	id := submitted.ID

	// The review queue lists it; the body carries its provenance.
	if rec := call(h, http.MethodGet, fmt.Sprintf("/api/pocs?engagement_id=%d", e.ID), ""); rec.Code != http.StatusOK {
		t.Fatalf("list = %d %s", rec.Code, rec.Body)
	}
	if rec := call(h, http.MethodGet, fmt.Sprintf("/api/pocs/%d", id), ""); rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), `"body":"print('poc')"`) || !strings.Contains(rec.Body.String(), "CVE-2021-44228") {
		t.Fatalf("get = %d %s", rec.Code, rec.Body)
	}

	// Approve: prepare with an enrolled key, then sign and submit the envelope.
	_, keyID, priv := signofftest.Operator(t, pgdb.NewOperators(pool), "alice", 1)
	prep := call(h, http.MethodPost, fmt.Sprintf("/api/pocs/%d/approve/prepare", id), `{"operator":"alice","key_id":"`+keyID+`"}`)
	var p map[string]string
	if err := json.Unmarshal(prep.Body.Bytes(), &p); prep.Code != http.StatusOK || err != nil || p["statement"] == "" {
		t.Fatalf("prepare = %d %s", prep.Code, prep.Body)
	}
	stmt, _ := base64.StdEncoding.DecodeString(p["statement"])
	env, _ := json.Marshal(signofftest.Sign(t, priv, stmt))
	rec := call(h, http.MethodPost, fmt.Sprintf("/api/pocs/%d/approve", id), `{"envelope":`+string(env)+`}`)
	var got pgdb.PoCArtifact
	if err := json.Unmarshal(rec.Body.Bytes(), &got); rec.Code != http.StatusOK || err != nil || got.Status != pgdb.PoCStatusApproved || got.SignoffID == nil {
		t.Fatalf("approve = %d %s", rec.Code, rec.Body)
	}
	if got.ReviewedBy != "alice" {
		t.Errorf("reviewed_by = %q", got.ReviewedBy)
	}
	if rev := bus.Recent(events.Filter{Type: events.TypePoCReviewed}); len(rev) != 1 || rev[0].Payload["status"] != "approved" {
		t.Errorf("poc_reviewed = %+v", rev)
	}
}

// TestPoCApproveStoresEvidence wires the evidence store and index into the API
// and proves approving a PoC records its body as an evidence blob, cited from
// its row — what the engagement's audit bundle reads.
func TestPoCApproveStoresEvidence(t *testing.T) {
	t.Parallel()
	dsn := pgtest.Acquire(t)
	ctx := context.Background()
	pool, err := pgdb.New(ctx, dsn, zap.NewNop())
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	t.Cleanup(pool.Close)
	eng := pgdb.NewEngagements(pool)
	eng.SetTargets(pgdb.NewTargets(pool))
	pocs := pgdb.NewPoCArtifacts(pool)
	store, err := evidence.New(t.TempDir(), 0, redact.New(nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	bus := events.NewMemBusWithDrain(nil, 32, events.DrainConfig{}, zap.NewNop())
	h := New(Deps{Engagements: eng, PoCs: pocs, Evidence: store, EvidenceIndex: pgdb.NewEvidenceIndex(pool), Bus: bus, Loc: time.UTC}).Handler()

	e, err := eng.Start(ctx, pgdb.Engagement{Name: "poc-evidence", Target: "app.example.com", Status: pgdb.EngagementInProgress})
	if err != nil {
		t.Fatal(err)
	}
	body := "print('poc')"
	draft, err := pocs.Draft(ctx, pgdb.DraftPoCInput{EngagementID: e.ID, Language: pgdb.PoCLanguagePython, Body: body, DraftedBy: "agent:conn-1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pocs.Submit(ctx, draft.ID, e.ID); err != nil {
		t.Fatal(err)
	}
	_, keyID, priv := signofftest.Operator(t, pgdb.NewOperators(pool), "alice", 1)
	prep := call(h, http.MethodPost, fmt.Sprintf("/api/pocs/%d/approve/prepare", draft.ID), `{"operator":"alice","key_id":"`+keyID+`"}`)
	var p map[string]string
	if err := json.Unmarshal(prep.Body.Bytes(), &p); prep.Code != http.StatusOK || err != nil {
		t.Fatalf("prepare = %d %s", prep.Code, prep.Body)
	}
	stmt, _ := base64.StdEncoding.DecodeString(p["statement"])
	env, _ := json.Marshal(signofftest.Sign(t, priv, stmt))
	rec := call(h, http.MethodPost, fmt.Sprintf("/api/pocs/%d/approve", draft.ID), `{"envelope":`+string(env)+`}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("approve = %d %s", rec.Code, rec.Body)
	}

	// The approved artifact's body is stored byte-exact (octet-stream, no
	// credential redaction): the blob's SHA equals the signed body_sha256 and
	// the evidence index cites it from the PoC row.
	approved, err := pocs.Get(ctx, draft.ID)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := store.Get(approved.BodySHA256); err != nil || string(b) != body {
		t.Errorf("evidence blob = %q, %v; want the exact body under %s", b, err, approved.BodySHA256)
	}
	if approved.BodySHA256 != pgdb.PoCBodyDigest(body) {
		t.Errorf("body_sha256 = %s, want %s", approved.BodySHA256, pgdb.PoCBodyDigest(body))
	}
	entries, err := pgdb.NewEvidenceIndex(pool).ForEngagement(ctx, e.ID, 50)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, entry := range entries {
		if entry.Kind == pgdb.EvidenceKindPoC && entry.RefTable == pgdb.EvidenceRefPoCArtifacts && entry.SHA256 == approved.BodySHA256 {
			found = true
		}
	}
	if !found {
		t.Errorf("no poc evidence ref at %s: %+v", approved.BodySHA256, entries)
	}
	if cited, ok, err := pgdb.NewEvidenceIndex(pool).Cited(ctx, approved.BodySHA256); err != nil || !ok || cited.Redacted {
		t.Errorf("evidence blob redacted or missing: %+v, %v, %v", cited, ok, err)
	}

	// Approving an absent id with evidence wired still answers 404 (the body
	// read precedes the approval).
	if rec := call(h, http.MethodPost, "/api/pocs/999999/approve", `{"envelope":{}}`); rec.Code != http.StatusNotFound {
		t.Errorf("approve an absent PoC with evidence = %d %s", rec.Code, rec.Body)
	}
}

func TestPoCRejectAPI(t *testing.T) {
	t.Parallel()
	h, _, eng, pocs, bus := newPoCAPI(t)
	ctx := context.Background()
	e, err := eng.Start(ctx, pgdb.Engagement{Name: "poc-api-reject", Target: "app.example.com", Status: pgdb.EngagementInProgress})
	if err != nil {
		t.Fatal(err)
	}
	draft, err := pocs.Draft(ctx, pgdb.DraftPoCInput{EngagementID: e.ID, Language: pgdb.PoCLanguageShell, Body: "echo x", DraftedBy: "agent:conn-1"})
	if err != nil {
		t.Fatal(err)
	}
	submitted, err := pocs.Submit(ctx, draft.ID, e.ID)
	if err != nil {
		t.Fatal(err)
	}
	rec := call(h, http.MethodPost, fmt.Sprintf("/api/pocs/%d/reject", submitted.ID), `{"reviewed_by":"alice"}`)
	var got pgdb.PoCArtifact
	if err := json.Unmarshal(rec.Body.Bytes(), &got); rec.Code != http.StatusOK || err != nil || got.Status != pgdb.PoCStatusRejected || got.ReviewedBy != "alice" {
		t.Fatalf("reject = %d %s", rec.Code, rec.Body)
	}
	if rev := bus.Recent(events.Filter{Type: events.TypePoCReviewed}); len(rev) != 1 || rev[0].Payload["status"] != "rejected" {
		t.Errorf("poc_reviewed = %+v", rev)
	}
	// A rejected PoC is not approvable.
	if rec := call(h, http.MethodPost, fmt.Sprintf("/api/pocs/%d/approve/prepare", submitted.ID), `{"operator":"alice","key_id":"x"}`); rec.Code != http.StatusConflict {
		t.Errorf("approve a rejected PoC = %d %s", rec.Code, rec.Body)
	}
}

func TestPoCAPIErrorPaths(t *testing.T) {
	t.Parallel()
	h, _, eng, pocs, _ := newPoCAPI(t)
	ctx := context.Background()
	e, err := eng.Start(ctx, pgdb.Engagement{Name: "poc-api-errors", Target: "app.example.com", Status: pgdb.EngagementInProgress})
	if err != nil {
		t.Fatal(err)
	}
	draft, err := pocs.Draft(ctx, pgdb.DraftPoCInput{EngagementID: e.ID, Language: pgdb.PoCLanguagePython, Body: "print(1)", DraftedBy: "agent:conn-1"})
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		method, path, body string
		code               int
	}{
		"bad id":          {http.MethodGet, "/api/pocs/x", "", http.StatusBadRequest},
		"unknown get":     {http.MethodGet, "/api/pocs/999999", "", http.StatusNotFound},
		"approve broken":  {http.MethodPost, fmt.Sprintf("/api/pocs/%d/approve", draft.ID), `{`, http.StatusBadRequest},
		"approve no env":  {http.MethodPost, fmt.Sprintf("/api/pocs/%d/approve", draft.ID), `{}`, http.StatusBadRequest},
		"approve draft":   {http.MethodPost, fmt.Sprintf("/api/pocs/%d/approve/prepare", draft.ID), `{"operator":"alice","key_id":"x"}`, http.StatusConflict},
		"reject bad id":   {http.MethodPost, "/api/pocs/x/reject", `{"reviewed_by":"a"}`, http.StatusBadRequest},
		"reject no name":  {http.MethodPost, fmt.Sprintf("/api/pocs/%d/reject", draft.ID), `{}`, http.StatusBadRequest},
		"reject broken":   {http.MethodPost, fmt.Sprintf("/api/pocs/%d/reject", draft.ID), `{`, http.StatusBadRequest},
		"reject draft":    {http.MethodPost, fmt.Sprintf("/api/pocs/%d/reject", draft.ID), `{"reviewed_by":"a"}`, http.StatusConflict},
		"prepare bad id":  {http.MethodPost, "/api/pocs/x/approve/prepare", `{}`, http.StatusBadRequest},
		"prepare unknown": {http.MethodPost, "/api/pocs/999999/approve/prepare", `{"operator":"a","key_id":"k"}`, http.StatusNotFound},
		"list bad eng":    {http.MethodGet, "/api/pocs?engagement_id=zzz", "", http.StatusBadRequest},
	} {
		if rec := call(h, tc.method, tc.path, tc.body); rec.Code != tc.code {
			t.Errorf("%s = %d %s, want %d", name, rec.Code, rec.Body, tc.code)
		}
	}
	if rec := call(New(Deps{}).Handler(), http.MethodGet, "/api/pocs", ""); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("list without Postgres = %d", rec.Code)
	}
	if rec := call(New(Deps{}).Handler(), http.MethodGet, "/api/pocs/1", ""); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("get without Postgres = %d", rec.Code)
	}
	if rec := call(New(Deps{}).Handler(), http.MethodPost, "/api/pocs/1/approve/prepare", `{}`); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("prepare without Postgres = %d", rec.Code)
	}
	if rec := call(New(Deps{}).Handler(), http.MethodPost, "/api/pocs/1/reject", `{"reviewed_by":"a"}`); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("reject without Postgres = %d", rec.Code)
	}
}
