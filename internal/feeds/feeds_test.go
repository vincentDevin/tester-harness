package feeds

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/zap"

	"tester-harness/internal/cve"
)

type fakeSink struct {
	cves      []cve.Record
	prov      []Provenance
	kev       []cve.KEVEntry
	kevAsOf   string
	epss      []cve.EPSSEntry
	epssAsOf  string
	epssPuts  int
	docs      []Doc
	docProv   []Provenance
	docHashes map[string]bool
	fetches   []Fetch
	putErr    error
	putDocErr error
	recordErr error
}

func (f *fakeSink) PutCVE(_ context.Context, rec cve.Record, p Provenance) error {
	if f.putErr != nil {
		return f.putErr
	}
	f.cves = append(f.cves, rec)
	f.prov = append(f.prov, p)
	return nil
}

func (f *fakeSink) PutKEV(_ context.Context, entries []cve.KEVEntry, asOf string, p Provenance) error {
	if f.putErr != nil {
		return f.putErr
	}
	f.kev = append(f.kev, entries...)
	f.kevAsOf = asOf
	f.prov = append(f.prov, p)
	return nil
}

func (f *fakeSink) PutEPSS(_ context.Context, entries []cve.EPSSEntry, asOf string, p Provenance) error {
	if f.putErr != nil {
		return f.putErr
	}
	f.epss = append(f.epss, entries...)
	f.epssAsOf = asOf
	f.epssPuts++
	f.prov = append(f.prov, p)
	return nil
}

func (f *fakeSink) RecordFetch(_ context.Context, x Fetch) error {
	f.fetches = append(f.fetches, x)
	return f.recordErr
}

// PutDoc records the extracted page and its provenance. A second identical
// fetch (same URL and digest) reports unchanged, like the real store keyed on
// source_url.
func (f *fakeSink) PutDoc(_ context.Context, doc Doc, p Provenance) (bool, error) {
	if f.putDocErr != nil {
		return false, f.putDocErr
	}
	f.docs = append(f.docs, doc)
	f.docProv = append(f.docProv, p)
	if f.docHashes == nil {
		f.docHashes = map[string]bool{}
	}
	key := p.URL + "\x00" + p.SHA256
	if f.docHashes[key] {
		return false, nil
	}
	f.docHashes[key] = true
	return true, nil
}

const kevBody = `{"title":"KEV","dateReleased":"2026-12-01T00:00:00.000Z","vulnerabilities":[` +
	`{"cveID":"CVE-2026-40001","dateAdded":"2026-11-01"},` +
	`{"cveID":"CVE-2026-40002","dateAdded":"2026-11-02"},` +
	`{"cveID":"not-a-cve","dateAdded":"2026-11-03"}]}`

const epssCSV = "#model_version:v2026.01.01.000,score_date:2026-12-01T00:00:00+0000\n" +
	"cve,epss,percentile\n" +
	"CVE-2026-40001,0.5,0.8\n" +
	"CVE-2026-40002,0.2,0.4\n"

func newWorker(srv *httptest.Server, sink Sink, maxBytes int64) *Worker {
	return New(srv.Client(), sink, maxBytes, zap.NewNop())
}

func shaOf(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestDefaultSourcesIncludeOSVBaseline(t *testing.T) {
	var names []string
	for _, s := range DefaultSources {
		if s.Format != cve.FormatOSV {
			continue
		}
		names = append(names, s.Name)
		if !s.Zip || !strings.HasSuffix(s.URL, "/all.zip") || !strings.HasPrefix(s.URL, "https://storage.googleapis.com/osv-vulnerabilities/") {
			t.Errorf("osv source %q = %+v, want a zip bulk export URL", s.Name, s)
		}
	}
	want := []string{"osv-pypi", "osv-go", "osv-maven", "osv-alpine"}
	if !slices.Equal(names, want) {
		t.Errorf("OSV ecosystems = %v, want exactly %v", names, want)
	}
}

func TestNewDefaultsMaxBytes(t *testing.T) {
	w := New(httptest.NewServer(http.NotFoundHandler()).Client(), &fakeSink{}, 0, zap.NewNop())
	if w.maxBytes != DefaultMaxBytes {
		t.Errorf("maxBytes = %d, want %d", w.maxBytes, DefaultMaxBytes)
	}
}

func TestPullImportsKEV(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(kevBody))
	}))
	t.Cleanup(srv.Close)
	sink := &fakeSink{}
	w := newWorker(srv, sink, 0)

	f := w.Pull(context.Background(), Source{Name: "kev", Format: cve.FormatKEV, URL: srv.URL})

	if f.Error != "" {
		t.Fatalf("pull error = %q", f.Error)
	}
	if f.Records != 2 || f.Ignored != 0 {
		t.Errorf("summary = %d records, %d ignored; want 2, 0", f.Records, f.Ignored)
	}
	if len(sink.kev) != 2 || sink.kevAsOf != "2026-12-01" {
		t.Errorf("kev entries = %d asOf %q; want 2, 2026-12-01", len(sink.kev), sink.kevAsOf)
	}
	if len(sink.fetches) != 1 {
		t.Fatalf("recorded %d fetches, want 1", len(sink.fetches))
	}
	got := sink.fetches[0]
	if got.Source != "kev" || got.Format != cve.FormatKEV || got.URL != srv.URL {
		t.Errorf("fetch provenance = %+v", got)
	}
	if got.SHA256 != shaOf([]byte(kevBody)) {
		t.Errorf("fetch digest = %s, want the body's sha256", got.SHA256)
	}
	if got.FetchedAt.IsZero() {
		t.Error("fetch time not recorded")
	}
}

func TestPullImportsOSV(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"id":"CVE-2026-40001","summary":"test osv"}`))
	}))
	t.Cleanup(srv.Close)
	sink := &fakeSink{}
	w := newWorker(srv, sink, 0)

	f := w.Pull(context.Background(), Source{Name: "osv", Format: cve.FormatOSV, URL: srv.URL})

	if f.Error != "" || f.Records != 1 {
		t.Fatalf("pull = %+v, want one clean record", f)
	}
	if len(sink.cves) != 1 || sink.cves[0].ID != "CVE-2026-40001" {
		t.Fatalf("cves = %+v", sink.cves)
	}
	if sink.prov[0].Source != cve.FormatOSV || sink.prov[0].URL != srv.URL || sink.prov[0].SHA256 == "" {
		t.Errorf("record provenance = %+v", sink.prov[0])
	}
}

type zipEntry struct{ name, body string }

// zipOf builds an in-memory zip archive of the given entries, the shape of an
// OSV per-ecosystem bulk export.
func zipOf(t *testing.T, entries ...zipEntry) []byte {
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

const osvFirst = `{"id":"GHSA-first","aliases":["CVE-2026-50001"],"summary":"first","published":"2026-12-01T00:00:00Z","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],"affected":[{"package":{"ecosystem":"PyPI","name":"leftpad"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.2.3"}]}]}]}`

func TestPullImportsOSVZip(t *testing.T) {
	// An OSV export is a zip of advisories, one JSON object per entry; each is
	// parsed through the same record path as a plain body.
	body := zipOf(t,
		zipEntry{name: "meta/", body: ""},
		zipEntry{name: "GHSA-first.json", body: osvFirst},
		zipEntry{name: "GHSA-second.json", body: `{"id":"GHSA-second","aliases":["CVE-2026-50002"],"summary":"second"}`},
		zipEntry{name: "GHSA-nocve.json", body: `{"id":"GHSA-nocve","summary":"no cve"}`},
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	sink := &fakeSink{}
	w := newWorker(srv, sink, 0)

	f := w.Pull(context.Background(), Source{Name: "osv-pypi", Format: cve.FormatOSV, URL: srv.URL, Zip: true})

	if f.Error != "" || f.Records != 2 || f.Ignored != 1 || f.Unordered != 0 {
		t.Fatalf("pull = %+v, want two records and one ignored", f)
	}
	if len(sink.cves) != 2 || sink.cves[0].ID != "CVE-2026-50001" || sink.cves[1].ID != "CVE-2026-50002" {
		t.Fatalf("cves = %+v", sink.cves)
	}
	first := sink.cves[0]
	if first.SourceID != "GHSA-first" || len(first.Affected) != 1 || len(first.Severities) != 1 {
		t.Errorf("first record = %+v, want its source id, range and severity", first)
	}
	if a := first.Affected[0]; a.Product != "leftpad" || a.Ecosystem != "PyPI" || a.Constraint == "" {
		t.Errorf("affected = %+v, want the PyPI range", a)
	}
	// Provenance is per pull and per ecosystem: the archive's digest, not an
	// entry's, filed under osv-pypi so another ecosystem cannot replace it.
	if p := sink.prov[0]; p.Source != "osv-pypi" || p.URL != srv.URL || p.FetchedAt.IsZero() {
		t.Errorf("record provenance = %+v", p)
	}
	if len(sink.fetches) != 1 {
		t.Fatalf("recorded %d fetches, want 1", len(sink.fetches))
	}
	got := sink.fetches[0]
	if got.Source != "osv-pypi" || got.Format != cve.FormatOSV || got.Error != "" {
		t.Errorf("fetch = %+v", got)
	}
	if got.SHA256 != shaOf(body) {
		t.Error("fetch digest must be the fetched archive's sha256")
	}
}

// TestPullOSVExportPerEcosystem pulls one real-shaped export per baseline
// ecosystem and checks each imports a record under its own source name. The
// Alpine export names ALPINE-CVE-... and puts the CVE in upstream.
func TestPullOSVExportPerEcosystem(t *testing.T) {
	cases := []struct {
		source, record, wantID, product string
	}{
		{"osv-pypi",
			`{"id":"GHSA-pypi","aliases":["CVE-2026-50001"],"summary":"pypi","affected":[{"package":{"ecosystem":"PyPI","name":"leftpad"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.2.3"}]}]}]}`,
			"CVE-2026-50001", "leftpad"},
		{"osv-go",
			`{"id":"GO-2026-50002","aliases":["CVE-2026-50002"],"summary":"go","affected":[{"package":{"ecosystem":"Go","name":"example.org/mod"},"ranges":[{"type":"SEMVER","events":[{"introduced":"1.0.0"},{"fixed":"1.0.1"}]}]}]}`,
			"CVE-2026-50002", "example.org/mod"},
		{"osv-maven",
			`{"id":"GHSA-maven","aliases":["CVE-2026-50003"],"summary":"maven","affected":[{"package":{"ecosystem":"Maven","name":"org.example:lib"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0"}]}]}]}`,
			"CVE-2026-50003", "org.example:lib"},
		{"osv-alpine",
			`{"id":"ALPINE-CVE-2026-50004","upstream":["CVE-2026-50004"],"summary":"alpine","affected":[{"package":{"ecosystem":"Alpine:v3.19","name":"openssl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.1.4-r0"}]}]}]}`,
			"CVE-2026-50004", "openssl"},
	}
	for _, tc := range cases {
		t.Run(tc.source, func(t *testing.T) {
			body := zipOf(t, zipEntry{name: "record.json", body: tc.record})
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write(body)
			}))
			t.Cleanup(srv.Close)
			sink := &fakeSink{}
			w := newWorker(srv, sink, 0)

			f := w.Pull(context.Background(), Source{Name: tc.source, Format: cve.FormatOSV, URL: srv.URL, Zip: true})

			if f.Error != "" || f.Records != 1 {
				t.Fatalf("pull = %+v, want one clean record", f)
			}
			if len(sink.cves) != 1 || sink.cves[0].ID != tc.wantID {
				t.Fatalf("cves = %+v, want the real CVE id", sink.cves)
			}
			if a := sink.cves[0].Affected; len(a) != 1 || a[0].Product != tc.product {
				t.Errorf("affected = %+v, want %q", a, tc.product)
			}
			if sink.prov[0].Source != tc.source {
				t.Errorf("record source = %q, want %q", sink.prov[0].Source, tc.source)
			}
		})
	}
}

func TestPullOSVZipEntryParseError(t *testing.T) {
	// Earlier entries are imported, and so is the good record before the
	// failure in the same entry: the recorded counts include both, and the
	// error names the failing entry.
	body := zipOf(t,
		zipEntry{name: "ok.json", body: `{"id":"CVE-2026-50003","summary":"ok"}`},
		zipEntry{name: "bad.json", body: `{"id":"CVE-2026-50005","summary":"kept"}` + "\n" + `{"id": 5}`},
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	sink := &fakeSink{}
	w := newWorker(srv, sink, 0)

	f := w.Pull(context.Background(), Source{Name: "osv-go", Format: cve.FormatOSV, URL: srv.URL, Zip: true})

	if !strings.Contains(f.Error, "bad.json") || !strings.Contains(f.Error, "record 2") {
		t.Fatalf("pull error = %q, want the entry and the failing record", f.Error)
	}
	if f.Records != 2 {
		t.Errorf("records = %d, want the entry before the failure plus the good record in it", f.Records)
	}
	if len(sink.cves) != 2 || sink.cves[1].ID != "CVE-2026-50005" {
		t.Errorf("cves = %+v, want the records stored before the failure", sink.cves)
	}
}

func TestPullOSVZipDecompressedTooLarge(t *testing.T) {
	// The archive directory is checked before any entry is inflated, so a
	// small zip that expands past the cap is refused without being drained.
	body := zipOf(t, zipEntry{name: "big.json", body: `{"id":"CVE-2026-50010","summary":"` + strings.Repeat("x", 8192) + `"}`})
	if int64(len(body)) >= 1024 {
		t.Fatalf("fixture archive is %d bytes, it must stay under the cap", len(body))
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	sink := &fakeSink{}
	w := newWorker(srv, sink, 1024) // cap below the decompressed size

	f := w.Pull(context.Background(), Source{Name: "osv-go", Format: cve.FormatOSV, URL: srv.URL, Zip: true})

	if !strings.Contains(f.Error, "decompressed") {
		t.Fatalf("pull error = %q, want the decompressed cap", f.Error)
	}
	if len(sink.cves) != 0 {
		t.Error("an oversized archive must not be imported")
	}
}

func TestPullOSVZipBadArchive(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("not a zip"))
	}))
	t.Cleanup(srv.Close)
	sink := &fakeSink{}
	w := newWorker(srv, sink, 0)

	f := w.Pull(context.Background(), Source{Name: "osv-go", Format: cve.FormatOSV, URL: srv.URL, Zip: true})

	if !strings.Contains(f.Error, "zip") {
		t.Fatalf("pull error = %q, want a zip error", f.Error)
	}
	if len(sink.cves) != 0 {
		t.Error("an unreadable archive must not be imported")
	}
}

func TestPullZipRequiresOSVFormat(t *testing.T) {
	// A zip source is only meaningful for the OSV bulk export; a misconfigured
	// one is refused before any fetch, with the format named.
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write(zipOf(t, zipEntry{name: "r.json", body: `{"id":"CVE-2026-50006"}`}))
	}))
	t.Cleanup(srv.Close)
	sink := &fakeSink{}
	w := newWorker(srv, sink, 0)

	f := w.Pull(context.Background(), Source{Name: "bogus", Format: cve.FormatCVE5, URL: srv.URL, Zip: true})

	if !strings.Contains(f.Error, "must be OSV") {
		t.Fatalf("pull error = %q, want the format refusal", f.Error)
	}
	if hits.Load() != 0 {
		t.Error("a misconfigured source must be refused before it is fetched")
	}
	if len(sink.fetches) != 1 || sink.fetches[0].Error == "" {
		t.Errorf("the refused pull must be recorded: %+v", sink.fetches)
	}
}

// understateZipEntry shrinks the central directory's declared uncompressed size
// for the named entry, so the directory understates what the entry holds.
func understateZipEntry(t *testing.T, body []byte, name string, size uint32) []byte {
	t.Helper()
	out := append([]byte(nil), body...)
	for i := 0; i+46 <= len(out); i++ {
		if !bytes.Equal(out[i:i+4], []byte{'P', 'K', 1, 2}) {
			continue
		}
		nameLen := int(binary.LittleEndian.Uint16(out[i+28 : i+30]))
		if string(out[i+46:i+46+nameLen]) != name {
			continue
		}
		binary.LittleEndian.PutUint32(out[i+24:i+28], size)
		return out
	}
	t.Fatalf("zip central directory entry %q not found", name)
	return nil
}

func TestPullOSVZipUnderstatedSizeIsAParseError(t *testing.T) {
	// The declared-total pre-check is the primary bound. An entry that
	// understates its size passes it, and archive/zip then refuses to read past
	// the declared size, surfacing as a parse error rather than a silent drain.
	record := `{"id":"CVE-2026-50011","summary":"understated"}`
	body := understateZipEntry(t, zipOf(t, zipEntry{name: "under.json", body: record}), "under.json", 8)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	sink := &fakeSink{}
	w := newWorker(srv, sink, 0)

	f := w.Pull(context.Background(), Source{Name: "osv-go", Format: cve.FormatOSV, URL: srv.URL, Zip: true})

	if !strings.Contains(f.Error, "under.json") {
		t.Fatalf("pull error = %q, want the entry's parse error", f.Error)
	}
	if len(sink.cves) != 0 {
		t.Errorf("an entry that understates its size imported %d records", len(sink.cves))
	}
}

func TestPullImportsEPSSGzip(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write([]byte(epssCSV)); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(buf.Bytes())
	}))
	t.Cleanup(srv.Close)
	sink := &fakeSink{}
	w := newWorker(srv, sink, 0)

	f := w.Pull(context.Background(), Source{Name: "epss", Format: cve.FormatEPSS, URL: srv.URL, Gzip: true})

	if f.Error != "" || f.Records != 2 {
		t.Fatalf("pull = %+v, want two clean records", f)
	}
	if len(sink.epss) != 2 || sink.epssAsOf != "2026-12-01" {
		t.Errorf("epss = %d asOf %q", len(sink.epss), sink.epssAsOf)
	}
	// The digest is the fetched (compressed) body, not the decompressed CSV.
	if f.SHA256 != shaOf(buf.Bytes()) {
		t.Error("fetch digest must be the compressed body's sha256")
	}
}

func TestPullFetchNon200(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(srv.Close)
	sink := &fakeSink{}
	w := newWorker(srv, sink, 0)

	f := w.Pull(context.Background(), Source{Name: "kev", Format: cve.FormatKEV, URL: srv.URL})

	if !strings.Contains(f.Error, "503") {
		t.Fatalf("pull error = %q, want the 503", f.Error)
	}
	if len(sink.kev) != 0 || len(sink.fetches) != 1 || sink.fetches[0].Error == "" {
		t.Errorf("a failed fetch must be skipped and recorded: kev=%d fetches=%+v", len(sink.kev), sink.fetches)
	}
}

func TestPullParseFailureIsSkipped(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("not json"))
	}))
	t.Cleanup(srv.Close)
	sink := &fakeSink{}
	w := newWorker(srv, sink, 0)

	f := w.Pull(context.Background(), Source{Name: "kev", Format: cve.FormatKEV, URL: srv.URL})

	if f.Error == "" || len(sink.kev) != 0 {
		t.Errorf("a parse failure must be recorded, not imported: %+v kev=%d", f, len(sink.kev))
	}
	if len(sink.fetches) != 1 || sink.fetches[0].Error == "" {
		t.Error("the failed pull must still record its provenance with the error")
	}
}

func TestPullBodyTooLarge(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("x", 16)))
	}))
	t.Cleanup(srv.Close)
	sink := &fakeSink{}
	w := newWorker(srv, sink, 8) // cap below the body size

	f := w.Pull(context.Background(), Source{Name: "kev", Format: cve.FormatKEV, URL: srv.URL})

	if !strings.Contains(f.Error, "cap") {
		t.Fatalf("pull error = %q, want the size cap", f.Error)
	}
	if len(sink.kev) != 0 {
		t.Error("an oversized body must not be imported")
	}
}

func TestPullClientErrorIsSkipped(t *testing.T) {
	// A client that always fails stands in for a governor denial: the worker
	// must log and record it, never return it.
	client := &http.Client{Transport: errRoundTripper{}}
	sink := &fakeSink{}
	w := New(client, sink, 0, zap.NewNop())

	f := w.Pull(context.Background(), Source{Name: "kev", Format: cve.FormatKEV, URL: "https://www.cisa.gov/x"})

	if f.Error == "" || len(sink.kev) != 0 || len(sink.fetches) != 1 {
		t.Errorf("a client error must be skipped and recorded: %+v", f)
	}
}

type errRoundTripper struct{}

func (errRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("egress feed: refused")
}

func TestPullNilClient(t *testing.T) {
	sink := &fakeSink{}
	w := New(nil, sink, 0, zap.NewNop())
	f := w.Pull(context.Background(), Source{Name: "kev", Format: cve.FormatKEV, URL: "https://www.cisa.gov/x"})
	if !strings.Contains(f.Error, "no outbound client") {
		t.Fatalf("pull error = %q, want no-client", f.Error)
	}
}

func TestPullBadURL(t *testing.T) {
	sink := &fakeSink{}
	w := New(httptest.NewServer(http.NotFoundHandler()).Client(), sink, 0, zap.NewNop())
	f := w.Pull(context.Background(), Source{Name: "kev", Format: cve.FormatKEV, URL: "://bad"})
	if f.Error == "" {
		t.Fatal("a malformed URL must be recorded as a fetch failure")
	}
}

func TestPullUnknownFormat(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("{}"))
	}))
	t.Cleanup(srv.Close)
	sink := &fakeSink{}
	w := newWorker(srv, sink, 0)

	f := w.Pull(context.Background(), Source{Name: "bogus", Format: "bogus", URL: srv.URL})

	if !strings.Contains(f.Error, cve.ErrFormat.Error()) {
		t.Fatalf("pull error = %q, want unknown format", f.Error)
	}
}

func TestPullDecompressedTooLarge(t *testing.T) {
	// A small compressed body that inflates past the cap must be refused.
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	// 4096 compressed bytes inflate to far more than the 1024-byte cap, while
	// the compressed body itself stays well under it.
	if _, err := gz.Write([]byte(strings.Repeat("x", 4096))); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(buf.Bytes())
	}))
	t.Cleanup(srv.Close)
	sink := &fakeSink{}
	w := newWorker(srv, sink, 1024) // cap below the decompressed size

	f := w.Pull(context.Background(), Source{Name: "epss", Format: cve.FormatEPSS, URL: srv.URL, Gzip: true})

	if !strings.Contains(f.Error, "decompressed") {
		t.Fatalf("pull error = %q, want the decompressed cap", f.Error)
	}
	if len(sink.epss) != 0 {
		t.Error("an inflated-too-far body must not be imported")
	}
}

func TestPullBadGzip(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("not gzip"))
	}))
	t.Cleanup(srv.Close)
	sink := &fakeSink{}
	w := newWorker(srv, sink, 0)

	f := w.Pull(context.Background(), Source{Name: "epss", Format: cve.FormatEPSS, URL: srv.URL, Gzip: true})

	if !strings.Contains(f.Error, "gzip") {
		t.Fatalf("pull error = %q, want gzip", f.Error)
	}
	if len(sink.epss) != 0 {
		t.Error("a bad gzip body must not be imported")
	}
}

func TestRecordFetchFailureIsLoggedNotFatal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(kevBody))
	}))
	t.Cleanup(srv.Close)
	sink := &fakeSink{recordErr: errors.New("record: down")}
	w := newWorker(srv, sink, 0)

	f := w.Pull(context.Background(), Source{Name: "kev", Format: cve.FormatKEV, URL: srv.URL})

	if f.Error != "" {
		t.Fatalf("a failing provenance recorder must not fail the pull: %q", f.Error)
	}
	if len(sink.kev) != 2 {
		t.Error("records must still be imported even if provenance recording fails")
	}
}

func TestPullNilSink(t *testing.T) {
	// A nil sink must not panic: the pull fails at fetch and record returns.
	w := New(httptest.NewServer(http.NotFoundHandler()).Client(), nil, 0, zap.NewNop())
	f := w.Pull(context.Background(), Source{Name: "kev", Format: cve.FormatKEV, URL: "://bad"})
	if f.Error == "" {
		t.Fatal("a bad URL must be recorded as a fetch failure even with a nil sink")
	}
}

type failReadBody struct{}

func (failReadBody) Read([]byte) (int, error) { return 0, errors.New("read boom") }
func (failReadBody) Close() error             { return nil }

type failReadTransport struct{}

func (failReadTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Body: failReadBody{}, Header: http.Header{}}, nil
}

func TestPullReadErrorIsSkipped(t *testing.T) {
	sink := &fakeSink{}
	w := New(&http.Client{Transport: failReadTransport{}}, sink, 0, zap.NewNop())

	f := w.Pull(context.Background(), Source{Name: "kev", Format: cve.FormatKEV, URL: "https://www.cisa.gov/x"})

	if !strings.Contains(f.Error, "read boom") {
		t.Fatalf("pull error = %q, want the body read error", f.Error)
	}
	if len(sink.kev) != 0 || len(sink.fetches) != 1 {
		t.Errorf("a read error must be skipped and recorded: kev=%d fetches=%+v", len(sink.kev), sink.fetches)
	}
}

func TestPullKEVPutError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(kevBody))
	}))
	t.Cleanup(srv.Close)
	sink := &fakeSink{putErr: errors.New("store down")}
	w := newWorker(srv, sink, 0)

	f := w.Pull(context.Background(), Source{Name: "kev", Format: cve.FormatKEV, URL: srv.URL})

	if !strings.Contains(f.Error, "store down") {
		t.Fatalf("pull error = %q, want the store error", f.Error)
	}
}

func TestPullEPSSParseError(t *testing.T) {
	bad := "cve,epss,percentile\nCVE-2026-40001,notanumber,0.8\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(bad))
	}))
	t.Cleanup(srv.Close)
	sink := &fakeSink{}
	w := newWorker(srv, sink, 0)

	f := w.Pull(context.Background(), Source{Name: "epss", Format: cve.FormatEPSS, URL: srv.URL})

	if f.Error == "" || len(sink.epss) != 0 {
		t.Errorf("an EPSS parse error must be recorded, not imported: %+v", f)
	}
}

func TestPullEPSSPutError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(epssCSV))
	}))
	t.Cleanup(srv.Close)
	sink := &fakeSink{putErr: errors.New("store down")}
	w := newWorker(srv, sink, 0)

	f := w.Pull(context.Background(), Source{Name: "epss", Format: cve.FormatEPSS, URL: srv.URL})

	if !strings.Contains(f.Error, "store down") {
		t.Fatalf("pull error = %q, want the store error", f.Error)
	}
}

func TestPullEPSSEmpty(t *testing.T) {
	// A header with no rows imports nothing and records a zero-summary pull.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("cve,epss,percentile\n"))
	}))
	t.Cleanup(srv.Close)
	sink := &fakeSink{}
	w := newWorker(srv, sink, 0)

	f := w.Pull(context.Background(), Source{Name: "epss", Format: cve.FormatEPSS, URL: srv.URL})

	if f.Error != "" || f.Records != 0 || len(sink.epss) != 0 {
		t.Errorf("empty EPSS = %+v, want a clean zero-record pull", f)
	}
}

func TestPullEPSSFlushesEachBatchAndTheLast(t *testing.T) {
	// A pull larger than one batch is stored batch by batch, and the final
	// partial batch is flushed explicitly rather than as a returned value.
	var b strings.Builder
	b.WriteString("cve,epss,percentile\n")
	for i := 0; i <= epssBatch; i++ {
		fmt.Fprintf(&b, "CVE-2026-%06d,0.1,0.2\n", 500000+i)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(b.String()))
	}))
	t.Cleanup(srv.Close)
	sink := &fakeSink{}
	w := newWorker(srv, sink, 0)

	f := w.Pull(context.Background(), Source{Name: "epss", Format: cve.FormatEPSS, URL: srv.URL})

	if f.Error != "" || f.Records != epssBatch+1 {
		t.Fatalf("pull = %+v, want %d records", f, epssBatch+1)
	}
	if sink.epssPuts != 2 || len(sink.epss) != epssBatch+1 {
		t.Errorf("puts = %d, entries = %d; want 2, %d", sink.epssPuts, len(sink.epss), epssBatch+1)
	}
}

func TestPullEPSSBatchPutError(t *testing.T) {
	// A store failure on a full batch stops the pull with that error.
	var b strings.Builder
	b.WriteString("cve,epss,percentile\n")
	for i := 0; i <= epssBatch; i++ {
		fmt.Fprintf(&b, "CVE-2026-%06d,0.1,0.2\n", 600000+i)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(b.String()))
	}))
	t.Cleanup(srv.Close)
	sink := &fakeSink{putErr: errors.New("store down")}
	w := newWorker(srv, sink, 0)

	f := w.Pull(context.Background(), Source{Name: "epss", Format: cve.FormatEPSS, URL: srv.URL})

	if !strings.Contains(f.Error, "store down") {
		t.Fatalf("pull error = %q, want the store error", f.Error)
	}
}

func TestRunDisabledWhenNoInterval(t *testing.T) {
	client := &http.Client{Transport: errRoundTripper{}} // would error if it fetched
	sink := &fakeSink{}
	w := New(client, sink, 0, zap.NewNop())
	// Point sources at an unreachable host; Run(0) must not call it.
	w.sources = []Source{{Name: "kev", Format: cve.FormatKEV, URL: "https://www.cisa.gov/x"}}

	w.Run(context.Background(), 0)
	if len(sink.fetches) != 0 {
		t.Error("Run with a zero interval must not pull")
	}
}

func TestRunPullsThenStopsOnCancel(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(kevBody))
	}))
	t.Cleanup(srv.Close)
	sink := &fakeSink{}
	w := newWorker(srv, sink, 0)
	w.sources = []Source{{Name: "kev", Format: cve.FormatKEV, URL: srv.URL}}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.Run(ctx, time.Millisecond)
	}()

	// Wait until at least the first immediate pull and one tick have run.
	deadline := time.Now().Add(2 * time.Second)
	for hits.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done

	if hits.Load() < 2 {
		t.Fatalf("Run pulled %d times, want at least 2", hits.Load())
	}
}
