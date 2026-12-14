package serve

import (
	"testing"

	"tester-harness/internal/feeds"
)

func TestFeedDocSources(t *testing.T) {
	got := feedDocSources("https://www.cisa.gov/news-events/cybersecurity-advisories, " +
		"http://insecure.example/x, not-a-url, https://example.test/a/b?q=1")
	if len(got) != 2 {
		t.Fatalf("feedDocSources = %+v, want the two https URLs", got)
	}
	if got[0].Name != "doc-www.cisa.gov-news-events-cybersecurity-advisories" || got[0].Format != feeds.FormatDocument {
		t.Errorf("first source = %+v", got[0])
	}
	if got[1].Name != "doc-example.test-a-b" || got[1].URL != "https://example.test/a/b?q=1" {
		t.Errorf("second source = %+v", got[1])
	}
}

func TestFeedMaxBytesEnv(t *testing.T) {
	t.Setenv("HARNESS_FEED_MAX_BYTES", "4096")
	if got := feedMaxBytes(); got != 4096 {
		t.Errorf("feedMaxBytes() = %d, want the configured 4096", got)
	}

	t.Setenv("HARNESS_FEED_MAX_BYTES", "not-a-number")
	if got := feedMaxBytes(); got != feeds.DefaultMaxBytes {
		t.Errorf("a malformed cap = %d, want the default %d", got, feeds.DefaultMaxBytes)
	}

	// The old unprefixed name is no longer read.
	t.Setenv("HARNESS_FEED_MAX_BYTES", "")
	t.Setenv("FEED_MAX_BYTES", "1")
	if got := feedMaxBytes(); got != feeds.DefaultMaxBytes {
		t.Errorf("legacy FEED_MAX_BYTES = %d, want the default %d", got, feeds.DefaultMaxBytes)
	}
}
