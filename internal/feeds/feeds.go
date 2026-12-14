// Package feeds is the background worker that pulls public CVE and
// exploitation-intelligence feeds through the egress governor and imports
// them into the CVE store, recording fetch provenance for every pull. It is
// off by default: it runs only when a positive pull interval is configured.
//
// Fetched content is data, never instructions: each feed body is parsed by the
// cve package and only the extracted fields are written. Nothing fetched is
// executed, and the worker can only reach the hosts the egress governor's feed
// allow-list names.
package feeds

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"go.uber.org/zap"

	"tester-harness/internal/cve"
)

// DefaultMaxBytes caps one feed body unless the caller sets a different cap.
const DefaultMaxBytes int64 = 256 << 20

// FormatDocument is a documentation page reduced to text, not a CVE feed.
const FormatDocument = "document"

// epssBatch is how many EPSS scores are stored at once.
const epssBatch = 5000

// Source is one public, keyless feed the worker can pull.
type Source struct {
	Name   string // a short name for logs and provenance
	Format string // cve.FormatOSV | cve.FormatCVE5 | cve.FormatKEV | cve.FormatEPSS
	URL    string
	Gzip   bool // the body is gzip-compressed
	Zip    bool // the body is a zip archive of records (an OSV bulk export)
}

// osvExportURL is the OSV bulk export for one ecosystem: a zip of JSON
// records, one advisory per entry.
func osvExportURL(ecosystem string) string {
	return "https://storage.googleapis.com/osv-vulnerabilities/" + ecosystem + "/all.zip"
}

// DefaultSources are the keyless-first feeds pulled on every cycle.
//
// The OSV baseline is scoped to the ecosystems whose bulk export decompresses
// inside DefaultMaxBytes: PyPI, Go, Maven and Alpine. npm (~380 MiB),
// Debian (~300 MiB) and Linux (~180 MiB, too little headroom) are not pulled;
// adding them needs a larger HARNESS_FEED_MAX_BYTES first.
var DefaultSources = []Source{
	{Name: "kev", Format: cve.FormatKEV, URL: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"},
	{Name: "epss", Format: cve.FormatEPSS, URL: "https://epss.cyentia.com/epss_scores-current.csv.gz", Gzip: true},
	{Name: "osv-pypi", Format: cve.FormatOSV, URL: osvExportURL("PyPI"), Zip: true},
	{Name: "osv-go", Format: cve.FormatOSV, URL: osvExportURL("Go"), Zip: true},
	{Name: "osv-maven", Format: cve.FormatOSV, URL: osvExportURL("Maven"), Zip: true},
	{Name: "osv-alpine", Format: cve.FormatOSV, URL: osvExportURL("Alpine"), Zip: true},
}

// DefaultDocSources are the keyless documentation pages pulled on every cycle.
// Both are on the CISA host the feed allow-list already names, and each is
// reduced to text before it is stored.
var DefaultDocSources = []Source{
	{Name: "doc-cisa-kev", Format: FormatDocument, URL: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"},
	{Name: "doc-cisa-advisories", Format: FormatDocument, URL: "https://www.cisa.gov/news-events/cybersecurity-advisories"},
}

// Provenance is where one import came from.
type Provenance struct {
	Source    string // the feed format
	URL       string
	FetchedAt time.Time
	SHA256    string
}

// Fetch is the provenance of one feed pull: the source, the URL it was
// fetched from, when, the digest of the fetched body, and what the import
// did. Error is empty on a clean pull.
type Fetch struct {
	Source    string
	Format    string
	URL       string
	FetchedAt time.Time
	SHA256    string
	Records   int
	Ignored   int
	Unordered int
	Error     string
}

// Sink receives imported records and fetch provenance. The server adapts the
// CVE and exploit-intel stores to it; tests use an in-memory double.
type Sink interface {
	PutCVE(ctx context.Context, rec cve.Record, p Provenance) error
	PutKEV(ctx context.Context, entries []cve.KEVEntry, asOf string, p Provenance) error
	PutEPSS(ctx context.Context, entries []cve.EPSSEntry, asOf string, p Provenance) error
	PutDoc(ctx context.Context, doc Doc, p Provenance) (changed bool, err error)
	RecordFetch(ctx context.Context, f Fetch) error
}

// Doc is one documentation page reduced to its title and text.
type Doc struct {
	Title string
	Text  string
}

// Worker pulls feeds on a schedule through one outbound client.
type Worker struct {
	client   *http.Client
	sink     Sink
	sources  []Source
	docs     []Source
	maxBytes int64
	log      *zap.Logger
}

// New returns a worker that fetches through client (in production, the egress
// governor's FeedClient — never http.DefaultClient) and imports through sink.
func New(client *http.Client, sink Sink, maxBytes int64, log *zap.Logger) *Worker {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}
	return &Worker{
		client:   client,
		sink:     sink,
		sources:  DefaultSources,
		maxBytes: maxBytes,
		log:      log,
	}
}

// WithDocs appends documentation sources and returns w. The caller decides
// whether any are collected: the server adds the defaults and operator extras
// only when the knowledge base is enabled.
func (w *Worker) WithDocs(extra []Source) *Worker {
	w.docs = append(w.docs, extra...)
	return w
}

// Run pulls every source immediately and then once per interval until ctx is
// cancelled. A non-positive interval disables it.
func (w *Worker) Run(ctx context.Context, every time.Duration) {
	if every <= 0 {
		return
	}
	w.pullAll(ctx)
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			w.pullAll(ctx)
		}
	}
}

func (w *Worker) pullAll(ctx context.Context) {
	for _, s := range w.sources {
		w.Pull(ctx, s)
	}
	for _, s := range w.docs {
		w.Pull(ctx, s)
	}
}

// sourceFor is the store source a feed's records are filed under. A
// per-ecosystem OSV export is named osv-<ecosystem>, so each ecosystem keeps
// its own affected ranges, severities and provenance instead of replacing a
// sibling's; everything else is filed under its format.
func (s Source) sourceFor() string {
	if s.Format == cve.FormatOSV && strings.HasPrefix(s.Name, s.Format+"-") {
		return s.Name
	}
	return s.Format
}

// Pull fetches one source, imports it, and records its provenance. A fetch or
// parse failure is logged and recorded, never returned: one source's failure
// must not stop the cycle.
func (w *Worker) Pull(ctx context.Context, s Source) Fetch {
	fetchedAt := time.Now().UTC()
	f := Fetch{Source: s.Name, Format: s.Format, URL: s.URL, FetchedAt: fetchedAt}
	if s.Format == FormatDocument {
		w.pullDoc(ctx, s, fetchedAt, &f)
		w.record(ctx, f)
		return f
	}
	if s.Zip && s.Format != cve.FormatOSV {
		f.Error = fmt.Sprintf("feeds: zip source %q must be OSV, got format %q", s.Name, s.Format)
		w.log.Warn("feed source misconfigured", zap.String("source", s.Name), zap.String("error", f.Error))
		w.record(ctx, f)
		return f
	}

	body, sha, err := w.fetch(ctx, s.URL)
	f.SHA256 = sha
	if err != nil {
		f.Error = err.Error()
		w.log.Warn("feed fetch failed", zap.String("source", s.Name), zap.Error(err))
		w.record(ctx, f)
		return f
	}

	summary, err := w.importBody(ctx, s, body, fetchedAt, sha)
	f.Records, f.Ignored, f.Unordered = summary.Records, summary.Ignored, summary.Unordered
	switch {
	case err != nil:
		f.Error = err.Error()
		w.log.Warn("feed import failed", zap.String("source", s.Name), zap.Error(err))
	default:
		w.log.Info("feed pulled", zap.String("source", s.Name),
			zap.Int("records", f.Records), zap.Int("ignored", f.Ignored), zap.Int("unordered", f.Unordered))
	}
	w.record(ctx, f)
	return f
}

// pullDoc fetches one documentation page, reduces it to text, and stores it
// through the sink. Only the extracted title and text leave the parser; nothing
// fetched is executed. A fetch or parse failure is recorded on f, never
// returned, so one page cannot stop the cycle.
func (w *Worker) pullDoc(ctx context.Context, s Source, fetchedAt time.Time, f *Fetch) {
	body, sha, err := w.fetch(ctx, s.URL)
	f.SHA256 = sha
	if err != nil {
		f.Error = err.Error()
		w.log.Warn("doc fetch failed", zap.String("source", s.Name), zap.Error(err))
		return
	}
	title, text, err := DocumentText(body)
	if err != nil {
		f.Error = err.Error()
		w.log.Warn("doc parse failed", zap.String("source", s.Name), zap.Error(err))
		return
	}
	if w.sink == nil {
		return
	}
	changed, err := w.sink.PutDoc(ctx, Doc{Title: title, Text: text}, Provenance{
		Source: s.Name, URL: s.URL, FetchedAt: fetchedAt, SHA256: sha,
	})
	switch {
	case err != nil:
		f.Error = err.Error()
		w.log.Warn("doc import failed", zap.String("source", s.Name), zap.Error(err))
	case changed:
		f.Records = 1
		w.log.Info("doc pulled", zap.String("source", s.Name), zap.String("title", title))
	default:
		f.Ignored = 1
		w.log.Debug("doc unchanged", zap.String("source", s.Name))
	}
}

func (w *Worker) record(ctx context.Context, f Fetch) {
	if w.sink == nil {
		return
	}
	if err := w.sink.RecordFetch(ctx, f); err != nil {
		w.log.Warn("recording feed provenance failed", zap.String("source", f.Source), zap.Error(err))
	}
}

// fetch gets the body, hashing it as it is read, and refuses a body over the
// cap. The client enforces the egress policy; this method only bounds size.
func (w *Worker) fetch(ctx context.Context, url string) ([]byte, string, error) {
	if w.client == nil {
		return nil, "", errors.New("feeds: no outbound client")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, "", err
	}
	resp, err := w.client.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("feed returned %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, w.maxBytes+1))
	if err != nil {
		return nil, "", err
	}
	if int64(len(body)) > w.maxBytes {
		return nil, "", fmt.Errorf("feed body exceeds the %d-byte cap", w.maxBytes)
	}
	sum := sha256.Sum256(body)
	return body, hex.EncodeToString(sum[:]), nil
}

// importBody parses a fetched body in its format and imports it through the
// sink, recording the fetch provenance on every written record.
func (w *Worker) importBody(ctx context.Context, s Source, body []byte, fetchedAt time.Time, sha string) (cve.Summary, error) {
	p := Provenance{Source: s.sourceFor(), URL: s.URL, FetchedAt: fetchedAt, SHA256: sha}
	if s.Zip {
		return w.importZip(ctx, s, body, p)
	}
	r := io.Reader(bytes.NewReader(body))
	if s.Gzip {
		gz, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return cve.Summary{}, fmt.Errorf("gzip: %w", err)
		}
		// Bound the decompressed size too: a small body must not expand past
		// the cap when inflated.
		dec, err := io.ReadAll(io.LimitReader(gz, w.maxBytes+1))
		_ = gz.Close()
		if err != nil {
			return cve.Summary{}, fmt.Errorf("gzip: %w", err)
		}
		if int64(len(dec)) > w.maxBytes {
			return cve.Summary{}, fmt.Errorf("decompressed feed exceeds the %d-byte cap", w.maxBytes)
		}
		r = bytes.NewReader(dec)
	}
	switch s.Format {
	case cve.FormatOSV, cve.FormatCVE5:
		return cve.Import(r, s.Format, func(rec cve.Record) error { return w.sink.PutCVE(ctx, rec, p) })
	case cve.FormatKEV:
		entries, asOf, err := cve.ParseKEV(r)
		if err != nil {
			return cve.Summary{}, err
		}
		if err := w.sink.PutKEV(ctx, entries, asOf, p); err != nil {
			return cve.Summary{}, err
		}
		return cve.Summary{Records: len(entries)}, nil
	case cve.FormatEPSS:
		var sum cve.Summary
		var batch []cve.EPSSEntry
		asOf := ""
		flush := func() error {
			if len(batch) == 0 {
				return nil
			}
			if err := w.sink.PutEPSS(ctx, batch, asOf, p); err != nil {
				return err
			}
			sum.Records, batch = sum.Records+len(batch), batch[:0]
			return nil
		}
		date, err := cve.ParseEPSS(r, func(e cve.EPSSEntry) error {
			batch = append(batch, e)
			if len(batch) == epssBatch {
				return flush()
			}
			return nil
		}, func(d string) { asOf = d })
		if err != nil {
			return sum, err
		}
		asOf = date
		if err := flush(); err != nil {
			return sum, err
		}
		return sum, nil
	}
	return cve.Summary{}, fmt.Errorf("%w: %q", cve.ErrFormat, s.Format)
}

// importZip imports an archive whose entries are records: OSV's bulk export
// is a zip of one JSON (or JSONL) advisory per entry. Entries are streamed one
// at a time and read through the same record path as a plain body, so the
// whole decompressed archive is never held in memory.
//
// The decompressed total is bounded by the same cap as the fetched body. The
// primary bound is the archive directory: its declared sizes are summed first,
// so an oversized archive is refused before any entry is inflated. The bytes
// actually read are counted again as defence in depth, but archive/zip already
// refuses to read past an entry's declared size, so this cannot trigger; a
// directory that understates a size surfaces as a zip parse error instead.
func (w *Worker) importZip(ctx context.Context, s Source, body []byte, p Provenance) (cve.Summary, error) {
	zr, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		return cve.Summary{}, fmt.Errorf("zip: %w", err)
	}
	var declared int64
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		declared += f.FileInfo().Size()
		// A sum that wraps negative is far past any sane cap either way.
		if declared < 0 || declared > w.maxBytes {
			return cve.Summary{}, fmt.Errorf("decompressed feed exceeds the %d-byte cap", w.maxBytes)
		}
	}
	put := func(rec cve.Record) error { return w.sink.PutCVE(ctx, rec, p) }
	var total cve.Summary
	remaining := w.maxBytes
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return total, fmt.Errorf("zip: %w", err)
		}
		entry := &countingReader{r: io.LimitReader(rc, remaining+1)}
		sum, err := cve.Import(entry, s.Format, put)
		_ = rc.Close()
		remaining -= entry.n
		// The entry's records were stored even if a later one in it failed, so
		// they count towards the pull's totals either way.
		total.Records += sum.Records
		total.Ignored += sum.Ignored
		total.Unordered += sum.Unordered
		if err != nil {
			return total, fmt.Errorf("%s: %w", f.Name, err)
		}
	}
	return total, nil
}

// countingReader counts the bytes read through it.
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}
