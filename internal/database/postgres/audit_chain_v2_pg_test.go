package postgres

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"tester-harness/internal/auditchain"
)

// sealV1 seals the unsealed rows as format 1 did, leaving no version: the
// rows a log sealed before format 2 holds.
func sealV1(t *testing.T, pool *Pool) {
	t.Helper()
	ctx := context.Background()
	rows, err := pool.Query(ctx, `SELECT `+chainSelectColumns+` FROM harness.activity_events WHERE hash IS NULL ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	var pending []chainedRow
	for rows.Next() {
		r, err := scanChainedRow(rows)
		if err != nil {
			t.Fatal(err)
		}
		pending = append(pending, r)
	}
	rows.Close()
	prev := ""
	for _, r := range pending {
		h := auditchain.HashV1(r.Row, prev)
		if _, err := pool.Exec(ctx, `UPDATE harness.activity_events SET prev_hash = NULLIF($2, ''), hash = $3 WHERE id = $1`, r.ID, prev, h); err != nil {
			t.Fatal(err)
		}
		prev = h
	}
}

func TestChainCarriesOnAcrossFormats(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	store := NewActivityEvents(pool)
	ctx := context.Background()

	seedActivity(t, store, 4)
	sealV1(t, pool)
	seedActivity(t, store, 3)
	if n, err := store.SealChain(ctx, 0); err != nil || n != 3 {
		t.Fatalf("SealChain = %d, %v", n, err)
	}
	got, err := store.VerifyChain(ctx)
	if err != nil || !got.Intact || got.Checked != 7 {
		t.Fatalf("a chain sealed across the formats = %+v, %v", got, err)
	}

	var v1, v2, leaves int
	if err := pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE chain_version IS NULL), count(*) FILTER (WHERE chain_version = 2),
		count(leaf_hash) FROM harness.activity_events`).Scan(&v1, &v2, &leaves); err != nil {
		t.Fatal(err)
	}
	if v1 != 4 || v2 != 3 || leaves != 3 {
		t.Errorf("versions: %d format 1, %d format 2, %d leaves", v1, v2, leaves)
	}

	// A format 2 row cannot be sealed without its leaf.
	if _, err := pool.Exec(ctx, `UPDATE harness.activity_events SET leaf_hash = NULL WHERE chain_version = 2`); err == nil {
		t.Error("a format 2 row lost its leaf")
	}
}

// An insert waits while another transaction holds the chain lock, so it can
// never take an id below a row that commits after it.
func TestInsertsWaitForTheChainLock(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	store := NewActivityEvents(pool)
	ctx := context.Background()

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lockActivityChain(ctx, tx); err != nil {
		t.Fatal(err)
	}
	inserted := make(chan error, 1)
	go func() {
		inserted <- store.Insert(ctx, ActivityEventInsert{EventType: "tool_call", Source: "agent", Payload: map[string]any{}})
	}()
	select {
	case err := <-inserted:
		t.Fatalf("an insert went through while the chain lock was held (%v)", err)
	case <-time.After(300 * time.Millisecond):
	}
	sealed := make(chan error, 1)
	go func() { _, err := store.SealChain(ctx, 0); sealed <- err }()
	select {
	case err := <-sealed:
		t.Fatalf("the sealer ran while the chain lock was held (%v)", err)
	case <-time.After(300 * time.Millisecond):
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-inserted; err != nil {
		t.Fatal(err)
	}
	if err := <-sealed; err != nil {
		t.Fatal(err)
	}
}

// Writers and sealers running at once, as two harness processes do, still
// leave one intact chain in id order.
func TestConcurrentWritersAndSealers(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	store := NewActivityEvents(pool)
	ctx := context.Background()

	const writers, batches, size = 4, 10, 3
	var wg sync.WaitGroup
	errs := make(chan error, writers*batches+64)
	done := make(chan struct{})
	for w := range writers {
		wg.Go(func() {
			for b := range batches {
				rows := make([]ActivityEventInsert, size)
				for i := range rows {
					rows[i] = ActivityEventInsert{EventID: fmt.Sprintf("w%d-b%d-%d", w, b, i), EventType: "tool_call", Source: "agent",
						Payload: map[string]any{"w": w}, CreatedAt: time.Now().UTC()}
				}
				if err := store.InsertBatch(ctx, rows); err != nil {
					errs <- err
				}
			}
		})
	}
	var sealers sync.WaitGroup
	for range 2 {
		sealers.Go(func() {
			for {
				select {
				case <-done:
					return
				default:
				}
				if _, err := store.SealChain(ctx, 5); err != nil {
					errs <- err
					return
				}
			}
		})
	}
	wg.Wait()
	close(done)
	sealers.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if _, err := store.SealChain(ctx, 0); err != nil {
		t.Fatal(err)
	}
	got, err := store.VerifyChain(ctx)
	if err != nil || !got.Intact || got.Checked != writers*batches*size || got.Unsealed != 0 {
		t.Fatalf("after concurrent writers and sealers: %+v, %v", got, err)
	}
}

func TestStreamChain(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	store := NewActivityEvents(pool)
	ctx := context.Background()
	seedActivity(t, store, 4)
	if _, err := store.SealChain(ctx, 3); err != nil {
		t.Fatal(err)
	}
	var ids []int64
	if err := store.StreamChain(ctx, 0, 0, func(e auditchain.Entry) error { ids = append(ids, e.RowID); return nil }); err != nil || len(ids) != 3 {
		t.Fatalf("sealed rows streamed = %v, %v (the unsealed one is left out)", ids, err)
	}
	var some []int64
	if err := store.StreamChain(ctx, ids[1], ids[1], func(e auditchain.Entry) error { some = append(some, e.RowID); return nil }); err != nil || len(some) != 1 {
		t.Errorf("one row = %v, %v", some, err)
	}
	stop := fmt.Errorf("stop")
	if err := store.StreamChain(ctx, 0, 0, func(auditchain.Entry) error { return stop }); err != stop {
		t.Errorf("fn's error = %v", err)
	}
	var nilStore *ActivityEvents
	if err := nilStore.StreamChain(ctx, 0, 0, nil); err == nil {
		t.Error("nil store streamed")
	}
}

func TestVerifyReportsGaps(t *testing.T) {
	t.Parallel()
	store := NewActivityEvents(newTestPool(t))
	ctx := context.Background()
	for _, n := range []int64{3, 4} {
		if err := store.Insert(ctx, ActivityEventInsert{EventType: "audit_gap", Source: "system",
			Payload: map[string]any{"dropped": n, "reason": "queue_full"}}); err != nil {
			t.Fatal(err)
		}
	}
	seedActivity(t, store, 2)
	got, err := store.VerifyChain(ctx)
	if err != nil || got.Gaps != 2 || got.Dropped != 7 || got.Unsealed != 4 {
		t.Fatalf("verify = %+v, %v", got, err)
	}
}
