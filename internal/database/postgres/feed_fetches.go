package postgres

import (
	"context"
	"errors"
	"fmt"

	"tester-harness/internal/feeds"
)

// FeedFetches records the provenance of each background feed pull.
type FeedFetches struct{ pool *Pool }

// NewFeedFetches returns the store over pool, or nil without one.
func NewFeedFetches(pool *Pool) *FeedFetches {
	if pool == nil {
		return nil
	}
	return &FeedFetches{pool: pool}
}

// Record stores one feed pull's provenance: the source URL, fetch time and
// body digest, beside what the import did. A failed pull keeps its error and
// an empty digest.
func (f *FeedFetches) Record(ctx context.Context, x feeds.Fetch) error {
	if f == nil {
		return errors.New("feed fetch store: postgres not configured")
	}
	if _, err := f.pool.Exec(ctx, `
		INSERT INTO harness.feed_fetches (source, format, url, fetched_at, sha256, records, ignored, unordered, error)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		x.Source, x.Format, x.URL, x.FetchedAt, x.SHA256, x.Records, x.Ignored, x.Unordered, x.Error); err != nil {
		return fmt.Errorf("record feed fetch: %w", err)
	}
	return nil
}
