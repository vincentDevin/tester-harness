package postgres

import (
	"context"
	"testing"
)

// A nil store (Postgres not configured) refuses every call instead of
// panicking, so the serve layer can wire optional stores safely.
func TestOperatorAndSignoffStoresNilSafe(t *testing.T) {
	t.Parallel()
	if NewOperators(nil) != nil || NewSignoffs(nil) != nil {
		t.Fatal("constructors must return nil for a nil pool")
	}
	ctx := context.Background()

	var ops *Operators
	if _, err := ops.Create(ctx, "x", ""); err == nil {
		t.Error("nil Operators.Create did not error")
	}
	if _, err := ops.Get(ctx, 1); err == nil {
		t.Error("nil Operators.Get did not error")
	}
	if _, err := ops.List(ctx); err == nil {
		t.Error("nil Operators.List did not error")
	}
	if err := ops.Disable(ctx, 1); err == nil {
		t.Error("nil Operators.Disable did not error")
	}
	if _, err := ops.EnrolKey(ctx, 1, "ed25519", nil, "k", "", nil); err == nil {
		t.Error("nil Operators.EnrolKey did not error")
	}
	if err := ops.RevokeKey(ctx, "k", "", nil); err == nil {
		t.Error("nil Operators.RevokeKey did not error")
	}
	if _, _, err := ops.ResolveKey(ctx, "k"); err == nil {
		t.Error("nil Operators.ResolveKey did not error")
	}

	var so *Signoffs
	if _, err := so.Insert(ctx, nil, SignoffInput{}); err == nil {
		t.Error("nil Signoffs.Insert did not error")
	}
	if _, err := so.Get(ctx, 1); err == nil {
		t.Error("nil Signoffs.Get did not error")
	}
	if _, err := so.ListForEngagement(ctx, 1); err == nil {
		t.Error("nil Signoffs.ListForEngagement did not error")
	}
}
