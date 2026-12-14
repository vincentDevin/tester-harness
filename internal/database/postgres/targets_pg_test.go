package postgres

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// TestTargetsCRUDRoundTrip pins the anchor entity's lifecycle: create,
// field-exact get, partial update, soft delete — and the load-bearing
// not-found contract of GetByPrimaryIdentifier: it wraps pgx.ErrNoRows,
// which FindOrCreateByName (and handler.respondStoreError) match via
// errors.Is. Pin migrated from the original string-substring assertion by
// b, exactly as the P2-12-era comment here invited.
func TestTargetsCRUDRoundTrip(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	store := NewTargets(pool)
	ctx := context.Background()

	created, err := store.Create(ctx, CreateTargetInput{
		Name: "App One", Kind: "app", PrimaryIdentifier: "app.example",
	})
	if err != nil {
		t.Fatalf("Create = %v, want nil", err)
	}
	if created.ID == uuid.Nil || created.Kind != "app" || created.DeletedAt != nil {
		t.Fatalf("created = %+v, want app kind, non-nil id, not deleted", created)
	}

	got, err := store.Get(ctx, created.ID)
	if err != nil {
		t.Fatalf("Get = %v, want nil", err)
	}
	if got.Name != "App One" || got.PrimaryIdentifier != "app.example" {
		t.Errorf("Get = %+v, want the created row back", got)
	}

	newName := "App One Renamed"
	updated, err := store.Update(ctx, created.ID, UpdateTargetInput{Name: &newName})
	if err != nil {
		t.Fatalf("Update = %v, want nil", err)
	}
	if updated.Name != newName || updated.PrimaryIdentifier != "app.example" {
		t.Errorf("Update = %+v, want renamed with identifier immutable", updated)
	}

	byIdent, err := store.GetByPrimaryIdentifier(ctx, "app.example")
	if err != nil {
		t.Fatalf("GetByPrimaryIdentifier = %v, want nil", err)
	}
	if byIdent.ID != created.ID {
		t.Errorf("GetByPrimaryIdentifier id = %s, want %s", byIdent.ID, created.ID)
	}

	if err := store.SoftDelete(ctx, created.ID); err != nil {
		t.Fatalf("SoftDelete = %v, want nil", err)
	}
	_, err = store.GetByPrimaryIdentifier(ctx, "app.example")
	if err == nil {
		t.Fatal("GetByPrimaryIdentifier after soft-delete = nil error, want not-found")
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("error = %q, want errors.Is(err, pgx.ErrNoRows) (FindOrCreateByName + respondStoreError match on it)", err)
	}
}

// TestFindOrCreateByNameConcurrentSameName is the audit's named requirement:
// N concurrent first-time creates of the same name must yield exactly ONE
// active row — the 0020 partial unique index + ON CONFLICT DO NOTHING + the
// lost-racer re-select. The race lives in Postgres, not Go memory, so it is
// a _pg_test, but the pool concurrency also makes it meaningful under -race
// .
func TestFindOrCreateByNameConcurrentSameName(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	store := NewTargets(pool)
	ctx := context.Background()

	const workers = 16
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		ids  = make(map[uuid.UUID]int)
		errs []error
	)
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			target, err := store.FindOrCreateByName(ctx, "racer.example")
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs = append(errs, err)
				return
			}
			ids[target.ID]++
		}()
	}
	wg.Wait()

	if len(errs) != 0 {
		t.Fatalf("errors = %v, want none (every racer must resolve to the winner's row)", errs)
	}
	if len(ids) != 1 {
		t.Fatalf("distinct ids = %d (%v), want exactly 1", len(ids), ids)
	}

	var n int
	err := pool.QueryRow(ctx,
		"SELECT count(*) FROM harness.targets WHERE primary_identifier = 'racer.example' AND deleted_at IS NULL").Scan(&n)
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 1 {
		t.Fatalf("active rows = %d, want exactly 1 (the 0020 unique-index guarantee)", n)
	}
}

// TestFindOrCreateByNameAfterSoftDelete pins the partial-index semantics:
// soft-deleted rows sit outside targets_primary_identifier_uidx, so a
// delete + re-engagement creates a FRESH active row (the 0007 semantic)
// .
func TestFindOrCreateByNameAfterSoftDelete(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	store := NewTargets(pool)
	ctx := context.Background()

	first, err := store.FindOrCreateByName(ctx, "phoenix.example")
	if err != nil {
		t.Fatalf("first FindOrCreateByName = %v, want nil", err)
	}
	if first.Kind != "host" {
		t.Errorf("auto-created kind = %q, want host", first.Kind)
	}
	if err := store.SoftDelete(ctx, first.ID); err != nil {
		t.Fatalf("SoftDelete = %v, want nil", err)
	}

	second, err := store.FindOrCreateByName(ctx, "phoenix.example")
	if err != nil {
		t.Fatalf("second FindOrCreateByName = %v, want nil", err)
	}
	if second.ID == first.ID {
		t.Fatal("second find-or-create returned the soft-deleted row, want a fresh one")
	}

	var total, active int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM harness.targets WHERE primary_identifier = 'phoenix.example'").Scan(&total); err != nil {
		t.Fatalf("count total: %v", err)
	}
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM harness.targets WHERE primary_identifier = 'phoenix.example' AND deleted_at IS NULL").Scan(&active); err != nil {
		t.Fatalf("count active: %v", err)
	}
	if total != 2 || active != 1 {
		t.Errorf("rows = %d total / %d active, want 2 / 1", total, active)
	}
}

// TestTargetsCreateDuplicateError pins the direct REST create path's 23505
// mapping: a duplicate active primary_identifier surfaces as the friendly
// "already exists" message, not raw pgx internals.
func TestTargetsCreateDuplicateError(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	store := NewTargets(pool)
	ctx := context.Background()

	if _, err := store.Create(ctx, CreateTargetInput{Name: "dup", Kind: "host", PrimaryIdentifier: "dup.example"}); err != nil {
		t.Fatalf("first Create = %v, want nil", err)
	}
	_, err := store.Create(ctx, CreateTargetInput{Name: "dup again", Kind: "host", PrimaryIdentifier: "dup.example"})
	if err == nil {
		t.Fatal("second Create = nil error, want duplicate rejection")
	}
	if !strings.Contains(err.Error(), `a target with primary_identifier "dup.example" already exists`) {
		t.Errorf("error = %q, want the mapped already-exists message", err)
	}
}
