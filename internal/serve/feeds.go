package serve

import (
	"context"
	"net/url"
	"strings"

	"github.com/google/uuid"

	"tester-harness/internal/cve"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/feeds"
	"tester-harness/internal/knowledge"
)

// feedSink adapts the CVE, exploit-intel and knowledge stores to feeds.Sink,
// mapping a pull's fetch provenance onto each written record.
type feedSink struct {
	cves    *pgdb.CVEs
	intel   *pgdb.ExploitIntel
	fetches *pgdb.FeedFetches
	kb      *pgdb.Knowledge
	indexer *knowledge.Indexer
}

// feedMaxBytes is the cap on one feed body, and on its decompressed content:
// HARNESS_FEED_MAX_BYTES when set, else feeds.DefaultMaxBytes.
func feedMaxBytes() int64 {
	return int64(envInt("HARNESS_FEED_MAX_BYTES", int(feeds.DefaultMaxBytes)))
}

func (s feedSink) PutCVE(ctx context.Context, rec cve.Record, p feeds.Provenance) error {
	return s.cves.Put(ctx, rec, pgdb.CVEImport{Source: p.Source, SHA256: p.SHA256, ImportedBy: "feeds", At: p.FetchedAt})
}

func (s feedSink) PutKEV(ctx context.Context, entries []cve.KEVEntry, asOf string, p feeds.Provenance) error {
	return s.intel.PutKEV(ctx, entries, asOf, p.SHA256)
}

func (s feedSink) PutEPSS(ctx context.Context, entries []cve.EPSSEntry, asOf string, p feeds.Provenance) error {
	return s.intel.PutEPSS(ctx, entries, asOf, p.SHA256)
}

// PutDoc stores one fetched documentation page as a knowledge item with its
// provenance. The item has no file path, so the filesystem sync never prunes
// it, and it is keyed on its source URL so a re-pull updates it in place. A
// changed page is embedded when an indexer exists; otherwise its chunks are
// stored with no embeddings so it is still readable without one.
func (s feedSink) PutDoc(ctx context.Context, doc feeds.Doc, p feeds.Provenance) (bool, error) {
	if s.kb == nil {
		return false, nil
	}
	title := strings.TrimSpace(doc.Title)
	if title == "" {
		title = p.Source
	}
	saved, changed, err := s.kb.UpsertFetchedItem(ctx, pgdb.KnowledgeItem{
		ID:          uuid.NewString(),
		Category:    "Fetched",
		Title:       title,
		FilePath:    "",
		Content:     doc.Text,
		ContentHash: p.SHA256,
		Source:      p.Source,
		SourceURL:   p.URL,
		FetchedAt:   p.FetchedAt,
	})
	if err != nil || !changed {
		return false, err
	}
	if s.indexer != nil {
		return true, s.indexer.IndexItem(ctx, saved.ID)
	}
	chunks := knowledge.ChunkText(doc.Text)
	inserts := make([]pgdb.ChunkInsert, 0, len(chunks))
	for i, chunk := range chunks {
		inserts = append(inserts, pgdb.ChunkInsert{ID: uuid.NewString(), ChunkIndex: i, ChunkText: chunk})
	}
	return true, s.kb.ReplaceChunks(ctx, saved.ID, inserts)
}

func (s feedSink) RecordFetch(ctx context.Context, f feeds.Fetch) error {
	return s.fetches.Record(ctx, f)
}

// feedDocSources parses HARNESS_FEED_DOC_URLS: a comma-separated list of extra
// https URLs. Each becomes a document source named doc-<host>-<sanitised path>;
// they still go through the egress governor's feed allow-list.
func feedDocSources(raw string) []feeds.Source {
	var out []feeds.Source
	for _, entry := range splitList(raw) {
		u, err := url.Parse(entry)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" {
			continue
		}
		out = append(out, feeds.Source{Name: docSourceName(u), Format: feeds.FormatDocument, URL: u.String()})
	}
	return out
}

// docSourceName names an operator-supplied page after its host and path.
func docSourceName(u *url.URL) string {
	name := "doc-" + u.Hostname()
	if p := sanitiseDocPath(u.Path); p != "" {
		name += "-" + p
	}
	return name
}

// sanitiseDocPath collapses everything that is not a letter or digit to one
// dash, so a path is safe in a source name.
func sanitiseDocPath(p string) string {
	var b strings.Builder
	lastDash := false
	for _, r := range p {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			lastDash = false
		case !lastDash:
			b.WriteByte('-')
			lastDash = true
		}
	}
	return strings.Trim(b.String(), "-")
}
