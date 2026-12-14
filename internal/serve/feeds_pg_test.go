package serve

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"tester-harness/internal/config"
	"tester-harness/internal/cve"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/feeds"
	"tester-harness/internal/knowledge"
	"tester-harness/internal/testkit/pgtest"
)

// TestFeedOSVFetchImportsWithProvenance: an OSV bulk export pulled through the
// worker lands in the CVE store with its per-source provenance, and the pull
// itself is recorded. The server is a local httptest; no network is touched.
func TestFeedOSVFetchImportsWithProvenance(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)

	archive := osvZip(t, zipEntry{name: "GHSA-pgcheck.json", body: `{"id":"GHSA-pgcheck","aliases":["CVE-2026-60001"],"summary":"pg check",` +
		`"affected":[{"package":{"ecosystem":"Go","name":"example.com/vuln"},` +
		`"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.0.1"}]}]}]}`})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(archive)
	}))
	t.Cleanup(srv.Close)

	worker := feeds.New(
		srv.Client(),
		feedSink{cves: pgdb.NewCVEs(pool), intel: pgdb.NewExploitIntel(pool), fetches: pgdb.NewFeedFetches(pool)},
		0, zap.NewNop(),
	)
	f := worker.Pull(ctx, feeds.Source{Name: "osv-go", Format: cve.FormatOSV, URL: srv.URL, Zip: true})
	if f.Error != "" || f.Records != 1 {
		t.Fatalf("pull = %+v, want one clean record", f)
	}

	var summary, summarySource string
	if err := pool.QueryRow(ctx, `SELECT summary, summary_source FROM harness.cve_records WHERE id = 'CVE-2026-60001'`).
		Scan(&summary, &summarySource); err != nil {
		t.Fatal(err)
	}
	if summary != "pg check" || summarySource != "osv-go" {
		t.Errorf("record = %q from %q, want the OSV summary under its ecosystem source", summary, summarySource)
	}

	var source, recordID, sha, importedBy string
	var fetchedAt time.Time
	if err := pool.QueryRow(ctx, `SELECT source, record_id, sha256, imported_by, fetched_at
		FROM harness.cve_sources WHERE cve_id = 'CVE-2026-60001' AND source = 'osv-go'`).
		Scan(&source, &recordID, &sha, &importedBy, &fetchedAt); err != nil {
		t.Fatal(err)
	}
	if recordID != "GHSA-pgcheck" || sha != f.SHA256 || importedBy != "feeds" {
		t.Errorf("cve source = %q %q %q; want the pull's provenance", recordID, sha, importedBy)
	}
	// Postgres keeps microseconds; the recorded time is the pull's, truncated.
	if d := f.FetchedAt.Sub(fetchedAt); d < 0 || d >= time.Microsecond {
		t.Errorf("cve source fetched_at = %v, want the pull's %v", fetchedAt, f.FetchedAt)
	}

	var product, ecosystem string
	if err := pool.QueryRow(ctx, `SELECT product, ecosystem FROM harness.cve_affected
		WHERE cve_id = 'CVE-2026-60001' AND source = 'osv-go'`).
		Scan(&product, &ecosystem); err != nil {
		t.Fatal(err)
	}
	if product != "example.com/vuln" || ecosystem != "Go" {
		t.Errorf("affected = %q %q, want the OSV package", product, ecosystem)
	}

	var url string
	var records int
	if err := pool.QueryRow(ctx, `SELECT url, records FROM harness.feed_fetches WHERE source = 'osv-go'`).
		Scan(&url, &records); err != nil {
		t.Fatal(err)
	}
	if url != srv.URL || records != 1 {
		t.Errorf("fetch provenance = %q %d, want the pull and its count", url, records)
	}
}

// TestFeedOSVPerEcosystemKeepsBothSources: a CVE exported by two ecosystems is
// imported twice, and each ecosystem keeps its own affected rows and
// provenance. A shared source would delete the first ecosystem's rows on the
// second pull (the store replaces per source).
func TestFeedOSVPerEcosystemKeepsBothSources(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)

	pypi := osvZip(t, zipEntry{name: "GHSA-60002.json", body: `{"id":"GHSA-60002","aliases":["CVE-2026-60002"],"summary":"pypi view",` +
		`"modified":"2026-12-01T00:00:00Z","affected":[{"package":{"ecosystem":"PyPI","name":"leftpad"},` +
		`"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.2.3"}]}]}]}`})
	goExport := osvZip(t, zipEntry{name: "GO-2026-60002.json", body: `{"id":"GO-2026-60002","aliases":["CVE-2026-60002"],"summary":"go view",` +
		`"modified":"2026-12-02T00:00:00Z","affected":[{"package":{"ecosystem":"Go","name":"example.com/vuln"},` +
		`"ranges":[{"type":"SEMVER","events":[{"introduced":"1.0.0"},{"fixed":"1.0.1"}]}]}]}`})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/PyPI/all.zip":
			_, _ = w.Write(pypi)
		case "/Go/all.zip":
			_, _ = w.Write(goExport)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	worker := feeds.New(
		srv.Client(),
		feedSink{cves: pgdb.NewCVEs(pool), intel: pgdb.NewExploitIntel(pool), fetches: pgdb.NewFeedFetches(pool)},
		0, zap.NewNop(),
	)
	for name, path := range map[string]string{"osv-pypi": "/PyPI/all.zip", "osv-go": "/Go/all.zip"} {
		if f := worker.Pull(ctx, feeds.Source{Name: name, Format: cve.FormatOSV, URL: srv.URL + path, Zip: true}); f.Error != "" || f.Records != 1 {
			t.Fatalf("%s pull = %+v, want one clean record", name, f)
		}
	}

	type row struct{ source, product string }
	rows, err := pool.Query(ctx, `SELECT source, product FROM harness.cve_affected
		WHERE cve_id = 'CVE-2026-60002' ORDER BY source`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.source, &r.product); err != nil {
			t.Fatal(err)
		}
		got = append(got, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	want := []row{{"osv-go", "example.com/vuln"}, {"osv-pypi", "leftpad"}}
	if !slices.Equal(got, want) {
		t.Errorf("affected = %+v, want each ecosystem's own", got)
	}

	var sources int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM harness.cve_sources WHERE cve_id = 'CVE-2026-60002'`).Scan(&sources); err != nil {
		t.Fatal(err)
	}
	if sources != 2 {
		t.Errorf("cve_sources rows = %d, want one per ecosystem", sources)
	}
	var summary, from string
	if err := pool.QueryRow(ctx, `SELECT summary, summary_source FROM harness.cve_records WHERE id = 'CVE-2026-60002'`).
		Scan(&summary, &from); err != nil {
		t.Fatal(err)
	}
	if summary != "go view" || from != "osv-go" {
		t.Errorf("summary = %q from %q, want the latest ecosystem's", summary, from)
	}
}

type zipEntry struct{ name, body string }

// osvZip builds an in-memory bulk-export archive, the shape OSV publishes: one
// JSON record skeleton per entry.
func osvZip(t *testing.T, entries ...zipEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		w, err := zw.Create(e.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(e.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestFeedSinkPutKEVAndEPSS(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	sink := feedSink{intel: pgdb.NewExploitIntel(pool)}
	prov := feeds.Provenance{SHA256: strings.Repeat("a", 64)}
	if err := sink.PutKEV(ctx, []cve.KEVEntry{{CVE: "CVE-2026-70001", Added: "2026-01-01"}}, "2026-01-02", prov); err != nil {
		t.Fatalf("PutKEV: %v", err)
	}
	if err := sink.PutEPSS(ctx, []cve.EPSSEntry{{CVE: "CVE-2026-70001", EPSS: 0.5, Percentile: 0.9}}, "2026-01-02", prov); err != nil {
		t.Fatalf("PutEPSS: %v", err)
	}
}

func TestFeedSinkPutDocDefaultsTitleToSource(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	kb := pgdb.NewKnowledge(pool)
	sink := feedSink{kb: kb}
	changed, err := sink.PutDoc(ctx, feeds.Doc{Text: "untitled body"}, feeds.Provenance{
		Source: "doc-source", URL: "https://example.test/untitled", FetchedAt: time.Now().UTC(), SHA256: "hash-untitled",
	})
	if err != nil || !changed {
		t.Fatalf("PutDoc = %v, %v", changed, err)
	}
	items, _, err := kb.ListItems(ctx, "Fetched", 0, 0, false)
	if err != nil || len(items) != 1 || items[0].Title != "doc-source" {
		t.Fatalf("items = %+v, %v; want title defaulted to source", items, err)
	}
}

// TestFeedSinkPutDoc: a fetched page is stored as a pathless knowledge item
// with its URL/hash/fetch time, chunked without embeddings when no indexer is
// configured, updated in place on a later change, and left alone by the
// filesystem sync's prune.
func TestFeedSinkPutDoc(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)

	kb := pgdb.NewKnowledge(pool)
	sink := feedSink{kb: kb}
	fetchedAt := time.Now().UTC().Truncate(time.Second)
	p := feeds.Provenance{Source: "doc-a", URL: "https://example.test/a", FetchedAt: fetchedAt, SHA256: "hash-1"}

	changed, err := sink.PutDoc(ctx, feeds.Doc{Title: "Advisory", Text: "first body"}, p)
	if err != nil || !changed {
		t.Fatalf("PutDoc = %v, %v; want a stored page", changed, err)
	}
	items, total, err := kb.ListItems(ctx, "Fetched", 0, 0, true)
	if err != nil || total != 1 || len(items) != 1 {
		t.Fatalf("items = %d/%d, %v", len(items), total, err)
	}
	item := items[0]
	if item.FilePath != "" || item.SourceURL != p.URL || item.Source != "doc-a" || item.ContentHash != "hash-1" {
		t.Errorf("stored item = %+v, want pathless fetched provenance", item)
	}
	if item.Title != "Advisory" || item.Content != "first body" || !item.FetchedAt.Equal(fetchedAt) {
		t.Errorf("stored item content = %+v", item)
	}
	chunks, err := kb.LoadChunksForItem(ctx, item.ID)
	if err != nil || len(chunks) == 0 {
		t.Fatalf("chunks = %+v, %v; want chunks stored without an indexer", chunks, err)
	}
	for _, c := range chunks {
		if len(c.Embedding) != 0 {
			t.Errorf("chunk embedding = %v, want nil with no indexer", c.Embedding)
		}
	}
	if !strings.Contains(chunks[0].ChunkText, "first body") {
		t.Errorf("chunk text = %q", chunks[0].ChunkText)
	}

	// A second identical pull is unchanged: no duplicate row or chunk rebuild.
	changed, err = sink.PutDoc(ctx, feeds.Doc{Title: "Advisory", Text: "first body"}, p)
	if err != nil || changed {
		t.Fatalf("second PutDoc = %v, %v; want unchanged", changed, err)
	}
	items, total, err = kb.ListItems(ctx, "Fetched", 0, 0, false)
	if err != nil || total != 1 || len(items) != 1 || items[0].ID != item.ID {
		t.Fatalf("after unchanged pull = %d/%d, %v", len(items), total, err)
	}

	// Changed text updates the same row and rewrites its chunks.
	p2 := p
	p2.SHA256 = "hash-2"
	p2.FetchedAt = fetchedAt.Add(time.Hour)
	changed, err = sink.PutDoc(ctx, feeds.Doc{Title: "Advisory v2", Text: "second body"}, p2)
	if err != nil || !changed {
		t.Fatalf("changed PutDoc = %v, %v", changed, err)
	}
	items, total, _ = kb.ListItems(ctx, "Fetched", 0, 0, true)
	if total != 1 || len(items) != 1 || items[0].ID != item.ID || items[0].Content != "second body" || items[0].ContentHash != "hash-2" {
		t.Fatalf("after change = %+v (total %d)", items, total)
	}
	chunks, _ = kb.LoadChunksForItem(ctx, item.ID)
	if len(chunks) == 0 || !strings.Contains(chunks[0].ChunkText, "second body") {
		t.Errorf("chunks after change = %+v", chunks)
	}

	// The filesystem sync must never prune a fetched item, which has no file.
	res, err := knowledge.Sync(ctx, knowledge.NewManager(kb, t.TempDir(), zap.NewNop()), nil)
	if err != nil || res.Removed != 0 {
		t.Fatalf("Sync = %+v, %v; want nothing removed", res, err)
	}
	if _, err := kb.GetItem(ctx, item.ID); err != nil {
		t.Errorf("fetched item was pruned: %v", err)
	}

	// A nil knowledge store makes PutDoc a no-op rather than a panic.
	if changed, err := (feedSink{}).PutDoc(ctx, feeds.Doc{Text: "x"}, p); changed || err != nil {
		t.Errorf("nil store PutDoc = %v, %v", changed, err)
	}
}

// TestFeedSinkPutDocIndexes: when an indexer is configured, a changed page is
// embedded through it rather than stored with nil embeddings.
func TestFeedSinkPutDocIndexes(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)

	embed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req knowledge.EmbeddingRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.Input) != 1 {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(knowledge.EmbeddingResponse{
			Data: []knowledge.EmbeddingData{{Embedding: make([]float64, 768)}},
		})
	}))
	t.Cleanup(embed.Close)

	kb := pgdb.NewKnowledge(pool)
	embedder := knowledge.NewEmbedder(&config.KnowledgeConfig{
		Embedding: config.EmbeddingConfig{Model: "fake", BaseURL: embed.URL, APIKey: "k"},
	}, nil, zap.NewNop())
	sink := feedSink{kb: kb, indexer: knowledge.NewIndexer(kb, embedder, zap.NewNop())}

	p := feeds.Provenance{Source: "doc-a", URL: "https://example.test/a", FetchedAt: time.Now().UTC(), SHA256: "hash-1"}
	changed, err := sink.PutDoc(ctx, feeds.Doc{Title: "Advisory", Text: "body text"}, p)
	if err != nil || !changed {
		t.Fatalf("PutDoc = %v, %v", changed, err)
	}
	items, _, err := kb.ListItems(ctx, "Fetched", 0, 0, false)
	if err != nil || len(items) != 1 {
		t.Fatalf("items = %+v, %v", items, err)
	}
	chunks, err := kb.LoadChunksForItem(ctx, items[0].ID)
	if err != nil || len(chunks) == 0 {
		t.Fatalf("chunks = %+v, %v", chunks, err)
	}
	for _, c := range chunks {
		if len(c.Embedding) != 768 {
			t.Errorf("chunk embedding = %d dims, want the indexer's 768", len(c.Embedding))
		}
	}
}
