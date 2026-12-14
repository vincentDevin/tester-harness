package postgres

import (
	"context"
	"strings"
	"testing"
)

func TestDiscoveredHostsNilReceiver(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	if NewDiscoveredHosts(nil) != nil {
		t.Error("NewDiscoveredHosts(nil) must return a nil store")
	}
	var d *DiscoveredHosts
	if _, err := d.UpsertHost(ctx, 1, "192.0.2.1", "", ""); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Errorf("UpsertHost = %v", err)
	}
	if _, err := d.UpsertService(ctx, 1, 80, "tcp", "", "", ""); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Errorf("UpsertService = %v", err)
	}
	if _, err := d.ListByEngagement(ctx, 1); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Errorf("ListByEngagement = %v", err)
	}
}

func TestDiscoveredHostsUpsertMergeAndList(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	engs, _, pool := newEngagementsStore(t)
	store := NewDiscoveredHosts(pool)
	eng, err := engs.Start(ctx, Engagement{Name: "dh", Target: "host.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	other, err := engs.Start(ctx, Engagement{Name: "dh2", Target: "other.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := store.UpsertHost(ctx, eng.ID, "  ", "", ""); err == nil || !strings.Contains(err.Error(), "address is required") {
		t.Errorf("blank address = %v", err)
	}

	h1, err := store.UpsertHost(ctx, eng.ID, " 192.0.2.10 ", "web.example.com", "nmap")
	if err != nil {
		t.Fatal(err)
	}
	// Re-upsert with empty hostname/source keeps the earlier values.
	h1again, err := store.UpsertHost(ctx, eng.ID, "192.0.2.10", "", "")
	if err != nil || h1again != h1 {
		t.Fatalf("re-upsert = %d, %v, want same id %d", h1again, err, h1)
	}
	h2, err := store.UpsertHost(ctx, eng.ID, "192.0.2.20", "", "")
	if err != nil || h2 == h1 {
		t.Fatalf("second host = %d, %v", h2, err)
	}
	// The same address under another engagement is a separate row.
	if hx, err := store.UpsertHost(ctx, other.ID, "192.0.2.10", "", ""); err != nil || hx == h1 {
		t.Fatalf("other engagement host = %d, %v", hx, err)
	}

	if _, err := store.UpsertService(ctx, h1, 443, "", "https", "1.0", "banner-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpsertService(ctx, h1, 80, "tcp", "http", "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpsertService(ctx, h1, 53, "udp", "dns", "", ""); err != nil {
		t.Fatal(err)
	}
	// Empty fields on conflict do not erase what is known; non-empty replace.
	if _, err := store.UpsertService(ctx, h1, 443, "tcp", "", "2.0", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpsertService(ctx, 987654, 22, "tcp", "", "", ""); err == nil || !strings.Contains(err.Error(), "upsert discovered service") {
		t.Errorf("service on unknown host = %v, want wrapped FK error", err)
	}

	hosts, err := store.ListByEngagement(ctx, eng.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 2 {
		t.Fatalf("hosts = %d, want 2", len(hosts))
	}
	byAddr := map[string]DiscoveredHost{}
	for _, h := range hosts {
		byAddr[h.Address] = h
	}
	web := byAddr["192.0.2.10"]
	if web.Hostname != "web.example.com" || web.Source != "nmap" || web.EngagementID != eng.ID {
		t.Errorf("host = %+v, want hostname/source preserved across blank re-upsert", web)
	}
	if len(web.Services) != 3 {
		t.Fatalf("services = %+v, want 3", web.Services)
	}
	// Ordered by port then proto.
	if web.Services[0].Port != 53 || web.Services[0].Proto != "udp" || web.Services[1].Port != 80 || web.Services[2].Port != 443 {
		t.Errorf("service order = %+v", web.Services)
	}
	if s := web.Services[2]; s.Proto != "tcp" || s.Service != "https" || s.Version != "2.0" || s.Banner != "banner-a" {
		t.Errorf("merged service = %+v, want empty-keeps/non-empty-replaces", s)
	}
	if bare := byAddr["192.0.2.20"]; bare.Services == nil || len(bare.Services) != 0 {
		t.Errorf("service-less host Services = %#v, want empty non-nil slice", bare.Services)
	}

	none, err := store.ListByEngagement(ctx, eng.ID+9999)
	if err != nil || none == nil || len(none) != 0 {
		t.Errorf("empty list = %#v, %v, want empty non-nil", none, err)
	}
}

func TestDiscoveredHostsClosedPool(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewDiscoveredHosts(closedPoolForStoreCov(t))
	if _, err := store.UpsertHost(ctx, 1, "192.0.2.1", "", ""); err == nil || !strings.Contains(err.Error(), "upsert discovered host") {
		t.Errorf("UpsertHost = %v", err)
	}
	if _, err := store.UpsertService(ctx, 1, 80, "tcp", "", "", ""); err == nil {
		t.Error("UpsertService = nil, want error")
	}
	if _, err := store.ListByEngagement(ctx, 1); err == nil || !strings.Contains(err.Error(), "list discovered hosts") {
		t.Errorf("ListByEngagement = %v", err)
	}
}
