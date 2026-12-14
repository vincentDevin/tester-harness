package postgres

import (
	"context"
	"testing"
	"time"
)

// TestAPIKeysLifecycle pins the Phase-E auth store: insert, hash lookup (the
// hot validation path), role round-trip, expiry visibility, revocation (incl.
// the false-on-repeat contract), and TouchLastUsed.
func TestAPIKeysLifecycle(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	store := NewAPIKeys(pool)
	ctx := context.Background()

	expires := time.Now().Add(24 * time.Hour).Truncate(time.Second)
	if err := store.Insert(ctx, APIKeyInsert{
		ID: "key-1", Name: "ci scraper", KeyPrefix: "key_abc", KeyHash: "hash-1",
		Role: "Recon", ExpiresAt: &expires,
	}); err != nil {
		t.Fatalf("Insert = %v, want nil", err)
	}
	if err := store.Insert(ctx, APIKeyInsert{
		ID: "key-2", Name: "forever key", KeyPrefix: "key_def", KeyHash: "hash-2",
	}); err != nil {
		t.Fatalf("Insert(no role/expiry) = %v, want nil", err)
	}

	val, err := store.GetByHash(ctx, "hash-1")
	if err != nil {
		t.Fatalf("GetByHash = %v, want nil", err)
	}
	if val == nil || val.ID != "key-1" || val.Role != "Recon" {
		t.Fatalf("validation = %+v, want key-1 with the Recon role-ACL", val)
	}
	if val.ExpiresAt == nil || val.RevokedAt != nil {
		t.Errorf("validation = %+v, want expiry set, not revoked", val)
	}

	if val, err := store.GetByHash(ctx, "no-such-hash"); err != nil || val != nil {
		t.Errorf("GetByHash(miss) = (%+v, %v), want (nil, nil)", val, err)
	}

	if err := store.TouchLastUsed(ctx, "key-1"); err != nil {
		t.Fatalf("TouchLastUsed = %v, want nil", err)
	}
	val, _ = store.GetByHash(ctx, "hash-1")
	if val.LastUsedAt == nil {
		t.Error("LastUsedAt = nil after TouchLastUsed, want stamped")
	}

	rows, err := store.List(ctx)
	if err != nil || len(rows) != 2 {
		t.Fatalf("List = (%d, %v), want 2 rows", len(rows), err)
	}

	ok, err := store.Revoke(ctx, "key-1")
	if err != nil || !ok {
		t.Fatalf("Revoke = (%v, %v), want (true, nil)", ok, err)
	}
	ok, err = store.Revoke(ctx, "key-1")
	if err != nil || ok {
		t.Errorf("second Revoke = (%v, %v), want (false, nil) — already revoked", ok, err)
	}
	val, _ = store.GetByHash(ctx, "hash-1")
	if val == nil || val.RevokedAt == nil {
		t.Errorf("validation after revoke = %+v, want RevokedAt stamped (auth layer decides)", val)
	}
}

// TestMCPSessionsLifecycle pins the Phase-A durable attribution record:
// insert on connect, UpdateBinding on start_engagement, Disconnect with the
// tool-call count, and the liveOnly List split.
func TestMCPSessionsLifecycle(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	store := NewMCPSessions(pool)
	ctx := context.Background()

	// A target+engagement for the binding leg.
	targets := NewTargets(pool)
	engagements := NewEngagements(pool)
	engagements.SetTargets(targets)
	eng, err := engagements.Start(ctx, Engagement{Name: "mcp sweep", Target: "mcp.example"})
	if err != nil {
		t.Fatalf("seed engagement: %v", err)
	}

	for _, in := range []MCPSessionInsert{
		{ID: "conn-live", SessionID: "sess-1", Transport: "sse", RemoteAddr: "10.0.0.9:1234", ClientName: "claude", ClientVersion: "1.0"},
		{ID: "conn-done", SessionID: "sess-2", Transport: "sse", RemoteAddr: "10.0.0.9:5678", ClientName: "cursor", ClientVersion: "2.0"},
	} {
		if err := store.Insert(ctx, in); err != nil {
			t.Fatalf("Insert(%s) = %v, want nil", in.ID, err)
		}
	}

	if err := store.UpdateBinding(ctx, "conn-live", eng.ID, eng.TargetID.UUID.String()); err != nil {
		t.Fatalf("UpdateBinding = %v, want nil", err)
	}
	if err := store.Disconnect(ctx, "conn-done", 7); err != nil {
		t.Fatalf("Disconnect = %v, want nil", err)
	}

	live, err := store.List(ctx, true, 10, 0)
	if err != nil {
		t.Fatalf("List(liveOnly) = %v, want nil", err)
	}
	if len(live) != 1 || live[0].ID != "conn-live" {
		t.Fatalf("live sessions = %+v, want only conn-live", live)
	}

	all, err := store.List(ctx, false, 10, 0)
	if err != nil || len(all) != 2 {
		t.Fatalf("List(all) = (%d, %v), want 2", len(all), err)
	}
}
