package postgres

import (
	"context"
	"testing"
)

func TestBackendHealthNilAndEmptyGuards(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	if NewBackendHealthStore(nil) != nil {
		t.Error("NewBackendHealthStore(nil) must return a nil store")
	}
	var s *BackendHealthStore
	if err := s.RecordSuccess(ctx, "x"); err != nil {
		t.Errorf("nil RecordSuccess = %v, want nil", err)
	}
	if err := s.RecordError(ctx, "x", 500, "boom"); err != nil {
		t.Errorf("nil RecordError = %v, want nil", err)
	}
	s.ObserveCompletion(ctx, "x", 200, "")

	pool := newTestPool(t)
	store := NewBackendHealthStore(pool)
	store.ObserveCompletion(ctx, "", 200, "")
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM harness.backend_health`).Scan(&n); err != nil || n != 0 {
		t.Errorf("rows after empty-model observe = %d (%v), want 0", n, err)
	}
}

func TestBackendHealthSuccessClearsError(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool := newTestPool(t)
	store := NewBackendHealthStore(pool)
	if err := store.RecordError(ctx, "m", 503, "down"); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordSuccess(ctx, "m"); err != nil {
		t.Fatal(err)
	}
	var code *int
	var msg *string
	var errAt, okAt any
	if err := pool.QueryRow(ctx, `SELECT last_error_code, last_error_msg, last_error_at, last_success_at FROM harness.backend_health WHERE backend='m'`).
		Scan(&code, &msg, &errAt, &okAt); err != nil {
		t.Fatal(err)
	}
	if code != nil || msg != nil || errAt != nil || okAt == nil {
		t.Errorf("after success: code=%v msg=%v errAt=%v okAt=%v, want error fields cleared", code, msg, errAt, okAt)
	}
	// A 3xx-5xx status is an error observation.
	store.ObserveCompletion(ctx, "m", 301, "moved")
	if err := pool.QueryRow(ctx, `SELECT last_error_code FROM harness.backend_health WHERE backend='m'`).Scan(&code); err != nil || code == nil || *code != 301 {
		t.Errorf("code = %v (%v), want 301", code, err)
	}
}

func TestBackendHealthClosedPool(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewBackendHealthStore(closedPoolForStoreCov(t))
	if err := store.RecordSuccess(ctx, "m"); err == nil {
		t.Error("RecordSuccess on closed pool = nil, want error")
	}
	if err := store.RecordError(ctx, "m", 500, "x"); err == nil {
		t.Error("RecordError on closed pool = nil, want error")
	}
	store.ObserveCompletion(ctx, "m", 200, "")
	store.ObserveCompletion(ctx, "m", 500, "x")
}
