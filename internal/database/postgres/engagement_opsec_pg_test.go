package postgres

import (
	"context"
	"errors"
	"testing"
)

func TestEngagementOpsecRoundTrip(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	ctx := context.Background()
	store := NewEngagements(pool)
	store.SetTargets(NewTargets(pool))

	eng, err := store.Start(ctx, Engagement{Name: "opsec", Target: "opsec.example.com", RoleID: "Recon", Opsec: " Stealth "})
	if err != nil {
		t.Fatal(err)
	}
	if eng.Opsec != "stealth" {
		t.Errorf("Start opsec = %q, want normalized %q", eng.Opsec, "stealth")
	}
	got, err := store.Get(ctx, eng.ID)
	if err != nil || got.Opsec != "stealth" {
		t.Fatalf("Get = %q, %v", got.Opsec, err)
	}

	prev, err := store.SetOpsec(ctx, eng.ID, "PARANOID")
	if err != nil || prev != "stealth" {
		t.Fatalf("SetOpsec = %q, %v; want previous stealth", prev, err)
	}
	opsec, role, err := store.OpsecFor(ctx, eng.ID)
	if err != nil || opsec != "paranoid" || role != "Recon" {
		t.Fatalf("OpsecFor = %q %q %v", opsec, role, err)
	}

	finished, err := store.Finish(ctx, eng.ID, "complete", nil)
	if err != nil || finished.Opsec != "paranoid" {
		t.Fatalf("Finish kept opsec %q, %v", finished.Opsec, err)
	}

	plain, err := store.Start(ctx, Engagement{Name: "plain", Target: "plain.example.com"})
	if err != nil || plain.Opsec != "" {
		t.Fatalf("default opsec = %q, %v", plain.Opsec, err)
	}

	if _, err := store.SetOpsec(ctx, 999999, "normal"); !errors.Is(err, ErrNotFound) {
		t.Errorf("SetOpsec(missing) = %v, want ErrNotFound", err)
	}
	if _, _, err := store.OpsecFor(ctx, 999999); !errors.Is(err, ErrNotFound) {
		t.Errorf("OpsecFor(missing) = %v, want ErrNotFound", err)
	}
	var nilStore *Engagements
	if _, err := nilStore.SetOpsec(ctx, 1, "normal"); err == nil {
		t.Error("nil store SetOpsec must error")
	}
	if _, _, err := nilStore.OpsecFor(ctx, 1); err == nil {
		t.Error("nil store OpsecFor must error")
	}
}
