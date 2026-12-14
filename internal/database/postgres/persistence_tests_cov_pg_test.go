package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestPersistenceTestsLifecycleAndErrors(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	if NewPersistenceTests(nil) != nil {
		t.Error("NewPersistenceTests(nil) must return a nil store")
	}
	engs, _, pool := newEngagementsStore(t)
	eng, err := engs.Start(ctx, Engagement{Name: "pt", Target: "host.example.com", Scope: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	store := NewPersistenceTests(pool)
	now := time.Now().UTC().Truncate(time.Second)

	created, err := store.Create(ctx, PersistenceTest{
		EngagementID: eng.ID, Box: "box-1", Target: "host.example.com", TechniqueID: "t1", ATTCK: "T1053",
		Kind: "beacon", Marker: "m1", TeardownCmd: "rm m1", VerifyCmd: "test -f m1", ExpiresAt: now.Add(time.Hour), Note: "n",
	})
	if err != nil {
		t.Fatalf("Create = %v", err)
	}
	if created.Status != "pending" || created.Kind != "beacon" || created.Note != "n" || created.Box != "box-1" {
		t.Fatalf("created = %+v, want defaults applied and fields persisted", created)
	}

	if err := store.MarkProven(ctx, created.ID, now); err != nil {
		t.Fatalf("MarkProven = %v", err)
	}
	got, err := store.Get(ctx, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "proven" || got.ProvenAt == nil || !got.ProvenAt.Equal(now) {
		t.Errorf("after MarkProven = %+v, want proven with timestamp", got)
	}
	live, err := store.ListLive(ctx)
	if err != nil || len(live) != 1 {
		t.Errorf("a proven test is still live: %d (%v)", len(live), err)
	}

	if err := store.MarkFailed(ctx, created.ID, "teardown unreachable"); err != nil {
		t.Fatalf("MarkFailed = %v", err)
	}
	got, _ = store.Get(ctx, created.ID)
	if got.Status != "failed" || got.Note != "teardown unreachable" {
		t.Errorf("after MarkFailed = %+v", got)
	}
	if live, _ := store.ListLive(ctx); len(live) != 0 {
		t.Errorf("a failed test must not be live, got %d", len(live))
	}

	// Unknown ids.
	if _, err := store.Get(ctx, 9999); !errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("Get(unknown) = %v, want pgx.ErrNoRows", err)
	}
	for name, fn := range map[string]func() error{
		"MarkDeployed": func() error { return store.MarkDeployed(ctx, 9999, now) },
		"MarkProven":   func() error { return store.MarkProven(ctx, 9999, now) },
		"MarkTornDown": func() error { return store.MarkTornDown(ctx, 9999, "torn_down", now) },
		"MarkFailed":   func() error { return store.MarkFailed(ctx, 9999, "x") },
	} {
		if err := fn(); err == nil || !strings.Contains(err.Error(), "not found") {
			t.Errorf("%s(unknown) = %v, want not found", name, err)
		}
	}

	// A CHECK violation surfaces as a wrapped create error.
	if _, err := store.Create(ctx, PersistenceTest{EngagementID: eng.ID, Kind: "bogus", ExpiresAt: now}); err == nil || !strings.Contains(err.Error(), "create persistence test") {
		t.Errorf("Create(bad kind) = %v, want wrapped error", err)
	}
}

func TestPersistenceTestsClosedPool(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewPersistenceTests(closedPoolForStoreCov(t))
	now := time.Now()
	if _, err := store.Create(ctx, PersistenceTest{ExpiresAt: now}); err == nil {
		t.Error("Create = nil, want error")
	}
	if _, err := store.Get(ctx, 1); err == nil || errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("Get = %v, want a wrapped query error", err)
	}
	if _, err := store.ListLive(ctx); err == nil {
		t.Error("ListLive = nil, want error")
	}
	if _, err := store.ListByEngagement(ctx, 1); err == nil {
		t.Error("ListByEngagement = nil, want error")
	}
	if err := store.MarkDeployed(ctx, 1, now); err == nil || strings.Contains(err.Error(), "not found") {
		t.Errorf("MarkDeployed = %v, want a wrapped exec error", err)
	}
}
