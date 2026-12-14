package postgres

import (
	"bytes"
	"context"
	"errors"
	"testing"
)

func TestOperatorRegistry(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	ops := NewOperators(pool)
	ctx := context.Background()

	op, err := ops.Create(ctx, "alice", "Alice Example")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if op.Handle != "alice" || !op.Enabled() {
		t.Errorf("operator = %+v", op)
	}
	if _, err := ops.Create(ctx, "alice", ""); err == nil {
		t.Error("a duplicate handle was accepted")
	}
	if _, err := ops.Create(ctx, "Alice!", ""); err == nil {
		t.Error("a non-slug handle was accepted")
	}

	pub := bytes.Repeat([]byte{1}, 32)
	key, err := ops.EnrolKey(ctx, op.ID, "ed25519", pub, "keyid-alice-1", "laptop", nil)
	if err != nil {
		t.Fatalf("EnrolKey: %v", err)
	}
	if !key.Active() {
		t.Error("a newly enrolled key is not active")
	}
	if _, err := ops.EnrolKey(ctx, op.ID, "rsa", pub, "k2", "", nil); err == nil {
		t.Error("a non-ed25519 algorithm was accepted")
	}
	if _, err := ops.EnrolKey(ctx, op.ID, "ed25519", []byte{1, 2, 3}, "k3", "", nil); err == nil {
		t.Error("a wrong-length public key was accepted")
	}
	if _, err := ops.EnrolKey(ctx, op.ID, "ed25519", pub, "keyid-alice-1", "", nil); err == nil {
		t.Error("a duplicate key_id was accepted")
	}

	got, err := ops.Get(ctx, op.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if len(got.Keys) != 1 || got.Keys[0].KeyID != "keyid-alice-1" {
		t.Errorf("keys = %+v", got.Keys)
	}
	rk, rop, err := ops.ResolveKey(ctx, "keyid-alice-1")
	if err != nil {
		t.Fatalf("ResolveKey: %v", err)
	}
	if rop.ID != op.ID || !bytes.Equal(rk.PublicKey, pub) {
		t.Errorf("ResolveKey = key %+v, operator %+v", rk, rop)
	}

	// Revoking a key stops it resolving, but earlier state still loads.
	if err := ops.RevokeKey(ctx, "keyid-alice-1", "rotated", nil); err != nil {
		t.Fatalf("RevokeKey: %v", err)
	}
	if _, _, err := ops.ResolveKey(ctx, "keyid-alice-1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a revoked key resolved: %v", err)
	}
	after, _ := ops.Get(ctx, op.ID)
	if len(after.Keys) != 1 || after.Keys[0].Active() {
		t.Error("a revoked key is missing from Get or still marked active")
	}
	if err := ops.RevokeKey(ctx, "keyid-alice-1", "again", nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("revoking an already-revoked key = %v, want ErrNotFound", err)
	}

	list, err := ops.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	var seen bool
	for _, o := range list {
		if o.ID == op.ID {
			seen = true
			if len(o.Keys) != 1 {
				t.Errorf("listed operator keys = %d, want 1", len(o.Keys))
			}
		}
	}
	if !seen {
		t.Error("the operator is missing from List")
	}
}

func TestOperatorDisableHidesKeysFromResolve(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	ops := NewOperators(pool)
	ctx := context.Background()

	op, err := ops.Create(ctx, "bob", "")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := ops.EnrolKey(ctx, op.ID, "ed25519", bytes.Repeat([]byte{2}, 32), "keyid-bob-1", "", nil); err != nil {
		t.Fatalf("EnrolKey: %v", err)
	}
	if _, _, err := ops.ResolveKey(ctx, "keyid-bob-1"); err != nil {
		t.Fatalf("ResolveKey before disable: %v", err)
	}
	if err := ops.Disable(ctx, op.ID); err != nil {
		t.Fatalf("Disable: %v", err)
	}
	if _, _, err := ops.ResolveKey(ctx, "keyid-bob-1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a disabled operator's key resolved: %v", err)
	}
	if got, _ := ops.Get(ctx, op.ID); got.Enabled() {
		t.Error("operator still enabled after Disable")
	}
	if _, err := ops.Get(ctx, 999999); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get of an unknown operator = %v, want ErrNotFound", err)
	}
	if err := ops.Disable(ctx, 999999); !errors.Is(err, ErrNotFound) {
		t.Errorf("Disable of an unknown operator = %v, want ErrNotFound", err)
	}
}
