package postgres

import (
	"context"
	"testing"
	"time"

	"tester-harness/internal/auditchain"
)

func seedActivity(t *testing.T, store *ActivityEvents, n int) {
	t.Helper()
	ctx := context.Background()
	rows := make([]ActivityEventInsert, 0, n)
	for i := 0; i < n; i++ {
		rows = append(rows, ActivityEventInsert{
			EventID:   "ev-" + time.Now().Format("150405.000000000"),
			EventType: "tool_call",
			Source:    "agent",
			ToolName:  "nmap",
			Status:    "completed",
			Payload:   map[string]any{"seq": i, "note": "activity"},
			CreatedAt: time.Now().UTC(),
		})
	}
	if err := store.InsertBatch(ctx, rows); err != nil {
		t.Fatalf("InsertBatch: %v", err)
	}
}

func TestChainSealsAndVerifies(t *testing.T) {
	t.Parallel()
	store := NewActivityEvents(newTestPool(t))
	ctx := context.Background()

	// An empty log verifies trivially — and must not report a break.
	empty, err := store.VerifyChain(ctx)
	if err != nil {
		t.Fatalf("VerifyChain(empty): %v", err)
	}
	if !empty.Intact || empty.Break != nil || empty.Checked != 0 {
		t.Fatalf("empty chain = %+v, want intact with nothing checked", empty)
	}

	seedActivity(t, store, 12)

	// Before sealing, rows are counted as unsealed rather than failing.
	before, err := store.VerifyChain(ctx)
	if err != nil {
		t.Fatalf("VerifyChain(unsealed): %v", err)
	}
	if before.Unsealed != 12 {
		t.Fatalf("unsealed = %d, want 12", before.Unsealed)
	}
	if !before.Intact {
		t.Error("unsealed rows were reported as a broken chain")
	}

	sealed, err := store.SealChain(ctx, 0)
	if err != nil {
		t.Fatalf("SealChain: %v", err)
	}
	if sealed != 12 {
		t.Fatalf("sealed %d rows, want 12", sealed)
	}

	got, err := store.VerifyChain(ctx)
	if err != nil {
		t.Fatalf("VerifyChain: %v", err)
	}
	if !got.Intact || got.Break != nil {
		t.Fatalf("chain = %+v, want intact", got)
	}
	if got.Checked != 12 || got.Unsealed != 0 {
		t.Fatalf("checked %d / unsealed %d, want 12 / 0", got.Checked, got.Unsealed)
	}
	if got.HeadHash == "" {
		t.Error("no head hash reported; an auditor has nothing to record")
	}
	if got.PrefixTruncated {
		t.Error("a chain sealed from genesis reports a truncated prefix")
	}

	// Sealing is idempotent and extends rather than restarts.
	head := got.HeadHash
	if n, err := store.SealChain(ctx, 0); err != nil || n != 0 {
		t.Fatalf("re-seal = (%d, %v), want (0, nil)", n, err)
	}
	seedActivity(t, store, 3)
	if _, err := store.SealChain(ctx, 0); err != nil {
		t.Fatalf("SealChain(more): %v", err)
	}
	extended, err := store.VerifyChain(ctx)
	if err != nil {
		t.Fatalf("VerifyChain(extended): %v", err)
	}
	if !extended.Intact || extended.Checked != 15 {
		t.Fatalf("extended chain = %+v, want intact with 15 rows", extended)
	}
	if extended.HeadHash == head {
		t.Error("appending rows did not move the head hash")
	}
}

// The whole claim: altering a stored row is detected.
func TestAlteredRowIsDetected(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	store := NewActivityEvents(pool)
	ctx := context.Background()

	seedActivity(t, store, 6)
	if _, err := store.SealChain(ctx, 0); err != nil {
		t.Fatalf("SealChain: %v", err)
	}

	var victim int64
	if err := pool.QueryRow(ctx,
		`SELECT id FROM harness.activity_events ORDER BY id ASC OFFSET 2 LIMIT 1`).Scan(&victim); err != nil {
		t.Fatalf("pick victim: %v", err)
	}

	// Quietly rewrite the record — the thing an operator would do to hide an
	// action, leaving the hashes untouched.
	if _, err := pool.Exec(ctx,
		`UPDATE harness.activity_events SET tool_name = 'something-innocuous' WHERE id = $1`, victim); err != nil {
		t.Fatalf("tamper: %v", err)
	}

	got, err := store.VerifyChain(ctx)
	if err != nil {
		t.Fatalf("VerifyChain: %v", err)
	}
	if got.Intact {
		t.Fatal("an altered row verified as intact")
	}
	if got.Break == nil || got.Break.RowID != victim {
		t.Fatalf("break = %+v, want row %d", got.Break, victim)
	}
	if got.Break.Expected == got.Break.Actual {
		t.Error("the break reports identical expected and actual hashes")
	}
}

// Editing a row AND its hash to match still breaks the chain, because the next
// row's prev_hash no longer lines up. This is what makes the chain worth more
// than a per-row checksum.
func TestAlteredRowWithRecomputedHashStillBreaksTheChain(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	store := NewActivityEvents(pool)
	ctx := context.Background()

	seedActivity(t, store, 6)
	if _, err := store.SealChain(ctx, 0); err != nil {
		t.Fatalf("SealChain: %v", err)
	}

	var victim int64
	if err := pool.QueryRow(ctx,
		`SELECT id FROM harness.activity_events ORDER BY id ASC OFFSET 2 LIMIT 1`).Scan(&victim); err != nil {
		t.Fatalf("pick victim: %v", err)
	}

	// Alter the row, then recompute its OWN hash correctly — the best a
	// tamperer can do without rewriting everything after it.
	if _, err := pool.Exec(ctx,
		`UPDATE harness.activity_events SET tool_name = 'covered-up' WHERE id = $1`, victim); err != nil {
		t.Fatalf("tamper: %v", err)
	}
	row, err := scanChainedRow(pool.QueryRow(ctx,
		`SELECT `+chainSelectColumns+` FROM harness.activity_events WHERE id = $1`, victim))
	if err != nil {
		t.Fatalf("read victim: %v", err)
	}
	leaf := auditchain.Leaf(row.Row)
	if _, err := pool.Exec(ctx,
		`UPDATE harness.activity_events SET leaf_hash = $2, hash = $3 WHERE id = $1`,
		victim, leaf, auditchain.Link(row.PrevHash, leaf)); err != nil {
		t.Fatalf("rewrite hash: %v", err)
	}

	got, err := store.VerifyChain(ctx)
	if err != nil {
		t.Fatalf("VerifyChain: %v", err)
	}
	if got.Intact {
		t.Fatal("a row altered together with its own hash verified as intact — the chain adds nothing over a checksum")
	}
	if got.Break == nil || got.Break.RowID <= victim {
		t.Fatalf("break = %+v, want a break at the row AFTER %d", got.Break, victim)
	}
}

// Deleting from the middle is detected; pruning the oldest rows is not a break
// but IS reported, so a truncated history is never mistaken for a complete one.
func TestDeletionDetectionAndPrefixTruncation(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	store := NewActivityEvents(pool)
	ctx := context.Background()

	seedActivity(t, store, 8)
	if _, err := store.SealChain(ctx, 0); err != nil {
		t.Fatalf("SealChain: %v", err)
	}

	// Prune the oldest two, as retention would.
	if _, err := pool.Exec(ctx,
		`DELETE FROM harness.activity_events WHERE id IN (
			SELECT id FROM harness.activity_events ORDER BY id ASC LIMIT 2)`); err != nil {
		t.Fatalf("prune: %v", err)
	}
	pruned, err := store.VerifyChain(ctx)
	if err != nil {
		t.Fatalf("VerifyChain(pruned): %v", err)
	}
	if !pruned.Intact {
		t.Fatalf("pruning the oldest rows broke the chain: %+v", pruned.Break)
	}
	if !pruned.PrefixTruncated {
		t.Error("a pruned prefix is not reported; a truncated history looks complete")
	}
	if pruned.Checked != 6 {
		t.Errorf("checked %d rows, want 6", pruned.Checked)
	}

	// Now delete from the middle — the thing a tamperer does to erase one act.
	var victim int64
	if err := pool.QueryRow(ctx,
		`SELECT id FROM harness.activity_events ORDER BY id ASC OFFSET 3 LIMIT 1`).Scan(&victim); err != nil {
		t.Fatalf("pick victim: %v", err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM harness.activity_events WHERE id = $1`, victim); err != nil {
		t.Fatalf("delete: %v", err)
	}

	got, err := store.VerifyChain(ctx)
	if err != nil {
		t.Fatalf("VerifyChain(deleted): %v", err)
	}
	if got.Intact {
		t.Fatal("a row deleted from the middle of the chain went undetected")
	}
	if got.Break == nil || got.Break.RowID <= victim {
		t.Fatalf("break = %+v, want a break at the row after the deleted %d", got.Break, victim)
	}
}

// Sealing must follow id order regardless of batch size, or the chain a later
// verification recomputes would not match the one that was written.
func TestSealingIsOrderedAcrossBatches(t *testing.T) {
	t.Parallel()
	store := NewActivityEvents(newTestPool(t))
	ctx := context.Background()

	seedActivity(t, store, 10)
	for {
		n, err := store.SealChain(ctx, 3) // deliberately smaller than the backlog
		if err != nil {
			t.Fatalf("SealChain: %v", err)
		}
		if n == 0 {
			break
		}
	}

	got, err := store.VerifyChain(ctx)
	if err != nil {
		t.Fatalf("VerifyChain: %v", err)
	}
	if !got.Intact || got.Checked != 10 {
		t.Fatalf("chain sealed in small batches = %+v, want intact with 10 rows", got)
	}
}
