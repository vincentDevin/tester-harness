package postgres

import (
	"context"
	"testing"
	"time"
)

func TestBackendHealthAccumulation(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	store := NewBackendHealthStore(pool)
	ctx := context.Background()

	type health struct {
		success, failure *time.Time
		code             *int
		msg              string
	}
	read := func(backend string) health {
		t.Helper()
		var h health
		if err := pool.QueryRow(ctx, `
			SELECT last_success_at, last_error_at, last_error_code, COALESCE(last_error_msg, '')
			FROM harness.backend_health WHERE backend = $1`, backend,
		).Scan(&h.success, &h.failure, &h.code, &h.msg); err != nil {
			t.Fatalf("read health for %s: %v", backend, err)
		}
		return h
	}

	if err := store.RecordSuccess(ctx, "claude"); err != nil {
		t.Fatalf("RecordSuccess = %v, want nil", err)
	}
	if err := store.RecordError(ctx, "claude", 502, "bad gateway"); err != nil {
		t.Fatalf("RecordError = %v, want nil", err)
	}
	got := read("claude")
	if got.success == nil || got.failure == nil {
		t.Errorf("health = %+v, want both stamps set", got)
	}
	if got.code == nil || *got.code != 502 || got.msg != "bad gateway" {
		t.Errorf("error fields = (%v, %q), want (502, bad gateway)", got.code, got.msg)
	}

	// The observer seam: status 200 routes to success, non-200 to error.
	store.ObserveCompletion(ctx, "gpt", 200, "")
	store.ObserveCompletion(ctx, "gpt", 429, "rate limited")
	if gpt := read("gpt"); gpt.success == nil || gpt.failure == nil {
		t.Errorf("observed health = %+v, want both stamps from ObserveCompletion", gpt)
	}
}
