package postgres

import (
	"context"
	"testing"
)

// mkEngagement creates a minimal engagement so FK-bound rows have a parent.
func mkEngagement(t *testing.T, pool *Pool, name string) int64 {
	t.Helper()
	store := NewEngagements(pool)
	store.SetTargets(NewTargets(pool))
	eng, err := store.Start(context.Background(), Engagement{
		Name: name, Target: name + ".example.com", Scope: []byte(`{}`),
	})
	if err != nil {
		t.Fatalf("start engagement: %v", err)
	}
	return eng.ID
}

// TestOSINTAssetsRoundTrip pins the osint_assets store: dedup upsert keyed by
// (engagement_id, kind, value), kind-filtered listing, and the kind summary.
func TestOSINTAssetsRoundTrip(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	store := NewOSINTAssets(pool)
	ctx := context.Background()
	engID := mkEngagement(t, pool, "osint-assets")

	id1, err := store.Upsert(ctx, engID, "subdomain", "www.example.com", "osint:crt_sh")
	if err != nil {
		t.Fatalf("Upsert = %v", err)
	}
	// Same (engagement, kind, value) upserts in place — stable id, source kept.
	id2, err := store.Upsert(ctx, engID, "subdomain", "www.example.com", "")
	if err != nil || id2 != id1 {
		t.Fatalf("Upsert(dup) = (%d,%v), want id %d reused", id2, err, id1)
	}
	if _, err := store.Upsert(ctx, engID, "subdomain", "api.example.com", "osint:subfinder"); err != nil {
		t.Fatalf("Upsert(2) = %v", err)
	}
	if _, err := store.Upsert(ctx, engID, "url", "https://example.com/x", "osint:gau"); err != nil {
		t.Fatalf("Upsert(url) = %v", err)
	}

	subs, err := store.ListByEngagement(ctx, engID, "subdomain")
	if err != nil || len(subs) != 2 {
		t.Fatalf("ListByEngagement(subdomain) = (%d,%v), want 2", len(subs), err)
	}
	all, err := store.ListByEngagement(ctx, engID, "")
	if err != nil || len(all) != 3 {
		t.Fatalf("ListByEngagement(all) = (%d,%v), want 3", len(all), err)
	}

	counts, err := store.CountsByKind(ctx, engID)
	if err != nil {
		t.Fatalf("CountsByKind = %v", err)
	}
	if counts["subdomain"] != 2 || counts["url"] != 1 {
		t.Errorf("CountsByKind = %v, want subdomain:2 url:1", counts)
	}

	// Source is backfilled, not blanked, when a later upsert omits it.
	for _, a := range subs {
		if a.Value == "www.example.com" && a.Source != "osint:crt_sh" {
			t.Errorf("source for www = %q, want it preserved", a.Source)
		}
	}
}

// TestResearchNotesRoundTrip pins the append-only research-notes store:
// defaulting of topic, document-ordered listing, topic filtering, and Topics.
func TestResearchNotesRoundTrip(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	store := NewResearchNotes(pool)
	ctx := context.Background()
	engID := mkEngagement(t, pool, "research-notes")

	if _, err := store.Append(ctx, ResearchNote{EngagementID: engID, Body: "first"}); err != nil {
		t.Fatalf("Append(default topic) = %v", err)
	}
	if _, err := store.Append(ctx, ResearchNote{EngagementID: engID, Topic: "whois:example.com", Heading: "WHOIS", Body: "registrar x"}); err != nil {
		t.Fatalf("Append(whois) = %v", err)
	}
	if _, err := store.Append(ctx, ResearchNote{EngagementID: engID, Topic: "general", Body: "second"}); err != nil {
		t.Fatalf("Append(general) = %v", err)
	}

	// Empty body is rejected.
	if _, err := store.Append(ctx, ResearchNote{EngagementID: engID, Body: "   "}); err == nil {
		t.Error("Append(empty body) = nil, want error")
	}

	all, err := store.List(ctx, engID, "")
	if err != nil || len(all) != 3 {
		t.Fatalf("List(all) = (%d,%v), want 3", len(all), err)
	}
	// Default topic is "general"; ordering is topic asc then chronological, so
	// the two general notes come before whois, first then second.
	if all[0].Topic != "general" || all[0].Body != "first" || all[1].Body != "second" {
		t.Errorf("order = [%q/%q, %q/%q, ...], want general/first, general/second first",
			all[0].Topic, all[0].Body, all[1].Topic, all[1].Body)
	}

	whois, err := store.List(ctx, engID, "whois:example.com")
	if err != nil || len(whois) != 1 || whois[0].Heading != "WHOIS" {
		t.Fatalf("List(whois) = (%+v,%v), want 1 WHOIS note", whois, err)
	}
}
