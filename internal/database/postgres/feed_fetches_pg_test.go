package postgres

import (
	"context"
	"testing"
	"time"

	"tester-harness/internal/feeds"
)

func TestFeedFetchesRecord(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool := newTestPool(t)
	store := NewFeedFetches(pool)
	fetchedAt := time.Date(2026, 12, 1, 3, 4, 5, 0, time.UTC)

	clean := feeds.Fetch{
		Source: "kev", Format: "kev", URL: "https://www.cisa.gov/kev.json",
		FetchedAt: fetchedAt, SHA256: "aaaa",
		Records: 2, Ignored: 1, Unordered: 0,
	}
	if err := store.Record(ctx, clean); err != nil {
		t.Fatal(err)
	}
	// A failed pull keeps its error and an empty digest.
	failed := feeds.Fetch{Source: "epss", Format: "epss", URL: "https://epss.cyentia.com/x.csv.gz", FetchedAt: fetchedAt, Error: "refused"}
	if err := store.Record(ctx, failed); err != nil {
		t.Fatal(err)
	}

	var source, format, url, sha, errmsg string
	var records, ignored, unordered int
	var at time.Time
	if err := pool.QueryRow(ctx, `SELECT source, format, url, fetched_at, sha256, records, ignored, unordered, error
		FROM harness.feed_fetches WHERE source = 'kev'`).
		Scan(&source, &format, &url, &at, &sha, &records, &ignored, &unordered, &errmsg); err != nil {
		t.Fatal(err)
	}
	if source != "kev" || format != "kev" || url != clean.URL || sha != "aaaa" || records != 2 || ignored != 1 || unordered != 0 || errmsg != "" {
		t.Errorf("clean fetch = %q %q %q %q %d %d %d %q", source, format, url, sha, records, ignored, unordered, errmsg)
	}
	if !at.Equal(fetchedAt) {
		t.Errorf("fetched_at = %v, want %v", at, fetchedAt)
	}

	if err := pool.QueryRow(ctx, `SELECT sha256, error FROM harness.feed_fetches WHERE source = 'epss'`).
		Scan(&sha, &errmsg); err != nil {
		t.Fatal(err)
	}
	if sha != "" || errmsg != "refused" {
		t.Errorf("failed fetch = sha %q error %q; want empty digest and the error", sha, errmsg)
	}
}
