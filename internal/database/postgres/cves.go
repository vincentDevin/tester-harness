package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"tester-harness/internal/cve"
	"tester-harness/internal/svcprint"
)

// CVEs keeps imported CVE data, each fact with the source that stated it.
type CVEs struct{ pool *Pool }

// NewCVEs returns the store over pool, or nil without one.
func NewCVEs(pool *Pool) *CVEs {
	if pool == nil {
		return nil
	}
	return &CVEs{pool: pool}
}

// CVEImport is where a record came from: its source (the feed format), the
// digest of the upload it came in, who imported it, and when.
type CVEImport struct {
	Source     string
	SHA256     string
	ImportedBy string
	At         time.Time
}

// Put stores what one source says about a CVE, in one transaction. It
// replaces that source's earlier ranges and severities and leaves every
// other source's alone. The summary and dates follow the most recently
// modified source.
func (c *CVEs) Put(ctx context.Context, rec cve.Record, from CVEImport) error {
	if c == nil {
		return errors.New("cve store: postgres not configured")
	}
	if from.At.IsZero() {
		from.At = time.Now()
	}
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin cve import: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `
		INSERT INTO harness.cve_records (id, summary, summary_source, published, modified)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (id) DO UPDATE SET summary = EXCLUDED.summary, summary_source = EXCLUDED.summary_source,
			published = COALESCE(EXCLUDED.published, cve_records.published), modified = EXCLUDED.modified, updated_at = now()
		WHERE cve_records.modified IS NULL OR EXCLUDED.modified >= cve_records.modified`,
		rec.ID, rec.Summary, from.Source, rec.Published, rec.Modified); err != nil {
		return fmt.Errorf("store cve: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO harness.cve_sources (cve_id, source, record_id, sha256, imported_by, fetched_at)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (cve_id, source) DO UPDATE SET record_id = EXCLUDED.record_id, sha256 = EXCLUDED.sha256,
			imported_by = EXCLUDED.imported_by, fetched_at = EXCLUDED.fetched_at`,
		rec.ID, from.Source, rec.SourceID, from.SHA256, from.ImportedBy, from.At); err != nil {
		return fmt.Errorf("store cve source: %w", err)
	}
	for _, table := range []string{"cve_affected", "cve_severities"} {
		if _, err := tx.Exec(ctx, `DELETE FROM harness.`+table+` WHERE cve_id = $1 AND source = $2`, rec.ID, from.Source); err != nil {
			return fmt.Errorf("replace %s: %w", table, err)
		}
	}
	for _, a := range rec.Affected {
		if _, err := tx.Exec(ctx, `INSERT INTO harness.cve_affected (cve_id, source, vendor, product, ecosystem, constraint_text, canonical)
			VALUES ($1, $2, $3, $4, $5, $6, $7)`, rec.ID, from.Source, a.Vendor, a.Product, a.Ecosystem, a.Constraint,
			svcprint.Canonical(a.Vendor, a.Product)); err != nil {
			return fmt.Errorf("store affected %s: %w", a.Product, err)
		}
	}
	for _, s := range rec.Severities {
		if _, err := tx.Exec(ctx, `INSERT INTO harness.cve_severities (cve_id, source, kind, score, vector)
			VALUES ($1, $2, $3, $4, $5) ON CONFLICT (cve_id, source, kind) DO NOTHING`,
			rec.ID, from.Source, s.Kind, s.Score, s.Vector); err != nil {
			return fmt.Errorf("store severity %s: %w", s.Kind, err)
		}
	}
	return tx.Commit(ctx)
}

// CVEDetail is everything held about a CVE, each fact with its source.
type CVEDetail struct {
	ID            string        `json:"id"`
	Summary       string        `json:"summary,omitempty"`
	SummarySource string        `json:"summary_source,omitempty"`
	Published     *time.Time    `json:"published,omitempty"`
	Modified      *time.Time    `json:"modified,omitempty"`
	Sources       []CVESource   `json:"sources"`
	Affected      []CVEAffected `json:"affected"`
	Severities    []CVESeverity `json:"severities"`
	// Assertions are agents' statements, each for its own engagement.
	Assertions []CVEAssertionRow `json:"assertions"`
	// Intel is what exploitation snapshots say, when one names the CVE.
	Intel *CVEIntel `json:"exploit_intel,omitempty"`
}

// CVEIntel is a CVE's exploitation intelligence, each fact with the snapshot
// (day and upload digest) it came from.
type CVEIntel struct {
	KEV            bool     `json:"kev"`
	KEVAdded       string   `json:"kev_added,omitempty"`
	KEVAsOf        string   `json:"kev_as_of,omitempty"`
	KEVSHA256      string   `json:"kev_sha256,omitempty"`
	EPSS           *float64 `json:"epss,omitempty"`
	EPSSPercentile *float64 `json:"epss_percentile,omitempty"`
	EPSSAsOf       string   `json:"epss_as_of,omitempty"`
	EPSSSHA256     string   `json:"epss_sha256,omitempty"`
}

// CVESource is one import of a CVE.
type CVESource struct {
	Source     string    `json:"source"`
	RecordID   string    `json:"record_id,omitempty"`
	SHA256     string    `json:"sha256"`
	ImportedBy string    `json:"imported_by,omitempty"`
	FetchedAt  time.Time `json:"fetched_at"`
}

// CVEAffected is a source's affected range.
type CVEAffected struct {
	Source     string `json:"source"`
	Vendor     string `json:"vendor,omitempty"`
	Product    string `json:"product"`
	Ecosystem  string `json:"ecosystem,omitempty"`
	Constraint string `json:"constraint"`
	Canonical  string `json:"canonical_product,omitempty"`
}

// CVESeverity is a source's score.
type CVESeverity struct {
	Source string   `json:"source"`
	Kind   string   `json:"kind"`
	Score  *float64 `json:"score,omitempty"`
	Vector string   `json:"vector,omitempty"`
}

// CVEAssertionRow is an agent's assertion as stored.
type CVEAssertionRow struct {
	EngagementID int64     `json:"engagement_id"`
	Vendor       string    `json:"vendor,omitempty"`
	Product      string    `json:"product"`
	Constraint   string    `json:"constraint"`
	Reference    string    `json:"reference,omitempty"`
	AssertedBy   string    `json:"asserted_by"`
	CreatedAt    time.Time `json:"created_at"`
}

// Get returns what is held about a CVE. Assertions are those of
// engagementID, or of every engagement when it is zero.
func (c *CVEs) Get(ctx context.Context, id string, engagementID int64) (CVEDetail, error) {
	if c == nil {
		return CVEDetail{}, errors.New("cve store: postgres not configured")
	}
	d := CVEDetail{ID: id}
	err := c.pool.QueryRow(ctx, `SELECT summary, summary_source, published, modified FROM harness.cve_records WHERE id = $1`, id).
		Scan(&d.Summary, &d.SummarySource, &d.Published, &d.Modified)
	known := err == nil
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return CVEDetail{}, fmt.Errorf("read cve: %w", err)
	}
	if d.Sources, err = collect(ctx, c.pool, "read cve", func(r pgx.Row) (x CVESource, err error) {
		err = r.Scan(&x.Source, &x.RecordID, &x.SHA256, &x.ImportedBy, &x.FetchedAt)
		return x, err
	}, `SELECT source, record_id, sha256, imported_by, fetched_at FROM harness.cve_sources
		WHERE cve_id = $1 ORDER BY source`, id); err != nil {
		return CVEDetail{}, err
	}
	if d.Affected, err = collect(ctx, c.pool, "read cve", func(r pgx.Row) (x CVEAffected, err error) {
		err = r.Scan(&x.Source, &x.Vendor, &x.Product, &x.Ecosystem, &x.Constraint, &x.Canonical)
		return x, err
	}, `SELECT source, vendor, product, ecosystem, constraint_text, canonical FROM harness.cve_affected
		WHERE cve_id = $1 ORDER BY source, product, id`, id); err != nil {
		return CVEDetail{}, err
	}
	if d.Severities, err = collect(ctx, c.pool, "read cve", func(r pgx.Row) (x CVESeverity, err error) {
		err = r.Scan(&x.Source, &x.Kind, &x.Score, &x.Vector)
		return x, err
	}, `SELECT source, kind, score::float8, vector FROM harness.cve_severities
		WHERE cve_id = $1 ORDER BY source, kind`, id); err != nil {
		return CVEDetail{}, err
	}
	if d.Assertions, err = collect(ctx, c.pool, "read cve", func(r pgx.Row) (x CVEAssertionRow, err error) {
		err = r.Scan(&x.EngagementID, &x.Vendor, &x.Product, &x.Constraint, &x.Reference, &x.AssertedBy, &x.CreatedAt)
		return x, err
	}, `SELECT engagement_id, vendor, product, constraint_text, reference, asserted_by, created_at
		FROM harness.cve_assertions WHERE cve_id = $1 AND ($2 = 0 OR engagement_id = $2) ORDER BY engagement_id, created_at`,
		id, engagementID); err != nil {
		return CVEDetail{}, err
	}
	var in CVEIntel
	err = c.pool.QueryRow(ctx, `SELECT kev, COALESCE(to_char(kev_added, 'YYYY-MM-DD'), ''), COALESCE(to_char(kev_as_of, 'YYYY-MM-DD'), ''),
		COALESCE(kev_sha256, ''), epss::float8, epss_percentile::float8, COALESCE(to_char(epss_as_of, 'YYYY-MM-DD'), ''), COALESCE(epss_sha256, '')
		FROM harness.exploit_intel WHERE cve_id = $1`, id).
		Scan(&in.KEV, &in.KEVAdded, &in.KEVAsOf, &in.KEVSHA256, &in.EPSS, &in.EPSSPercentile, &in.EPSSAsOf, &in.EPSSSHA256)
	switch {
	case err == nil:
		d.Intel = &in
	case !errors.Is(err, pgx.ErrNoRows):
		return CVEDetail{}, fmt.Errorf("read exploit intel: %w", err)
	}
	if !known && len(d.Assertions) == 0 && d.Intel == nil {
		return CVEDetail{}, ErrNotFound
	}
	return d, nil
}
