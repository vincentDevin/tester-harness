package httpapi

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/testkit/pgtest"
)

// The console reads an engagement's captured HTTP, narrowed, and what a
// finding cites.
func TestHTTPExchangesAPI(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "api-capture", Target: "app.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	store := pgdb.NewHTTPExchanges(pool)
	for i, path := range []string{"/login", "/admin"} {
		status := 200 + i*103
		in := pgdb.RecordHTTPExchangeInput{Document: pgdb.EvidenceBlob{SHA256: strings.Repeat(string("ab"[i]), 64), Bytes: 80,
			MediaType: "application/vnd.harness.http-exchange+json"}}
		in.EngagementID, in.CaptureID, in.Method, in.Host, in.Path, in.Status = eng.ID, path, "GET", "app.example.com", path, &status
		in.Protocol = []string{"HTTP/1.1", "HTTP/2.0"}[i]
		in.StartedAt, in.EvidenceSHA256 = time.Now().Add(time.Duration(i)*time.Second), in.Document.SHA256
		if _, err := store.Record(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	h := New(Deps{Engagements: engs, HTTPExchanges: store}).Handler()
	id := strconv.FormatInt(eng.ID, 10)
	items := func(path string) []pgdb.HTTPExchange {
		t.Helper()
		rec := get(h, path)
		if rec.Code != 200 {
			t.Fatalf("%s = %d %s", path, rec.Code, rec.Body.String())
		}
		var body struct{ Items []pgdb.HTTPExchange }
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.Items == nil {
			t.Fatalf("%s: %v %s", path, err, rec.Body.String())
		}
		return body.Items
	}
	if all := items("/api/engagements/" + id + "/http-exchanges"); len(all) != 2 || all[0].Path != "/login" {
		t.Errorf("all = %+v", all)
	}
	if h2 := items("/api/engagements/" + id + "/http-exchanges?protocol=HTTP/2.0"); len(h2) != 1 || h2[0].Path != "/admin" || h2[0].Protocol != "HTTP/2.0" {
		t.Errorf("HTTP/2 = %+v", h2)
	}
	admin := items("/api/engagements/" + id + "/http-exchanges?status=303&path_prefix=/adm")
	if len(admin) != 1 || admin[0].Path != "/admin" {
		t.Fatalf("narrowed = %+v", admin)
	}
	if got := items("/api/vulnerabilities/99/http-exchanges"); len(got) != 0 {
		t.Errorf("an uncited finding = %+v", got)
	}
	if _, err := store.Cite(ctx, eng.ID, 99, []int64{admin[0].ID}); err != nil {
		t.Fatal(err)
	}
	if got := items("/api/vulnerabilities/99/http-exchanges"); len(got) != 1 || got[0].ID != admin[0].ID {
		t.Errorf("cited = %+v", got)
	}

	for path, code := range map[string]int{
		"/api/engagements/x/http-exchanges":     400,
		"/api/vulnerabilities/x/http-exchanges": 400,
	} {
		if rec := get(h, path); rec.Code != code {
			t.Errorf("%s = %d, want %d", path, rec.Code, code)
		}
	}
	bare := New(Deps{Engagements: engs}).Handler()
	for _, path := range []string{"/api/engagements/" + id + "/http-exchanges", "/api/vulnerabilities/1/http-exchanges"} {
		if rec := get(bare, path); rec.Code != 503 {
			t.Errorf("%s without a store = %d", path, rec.Code)
		}
	}
	pool.Close()
	for _, path := range []string{"/api/engagements/" + id + "/http-exchanges", "/api/vulnerabilities/1/http-exchanges"} {
		if rec := get(h, path); rec.Code != 500 {
			t.Errorf("%s with the database gone = %d", path, rec.Code)
		}
	}
}
