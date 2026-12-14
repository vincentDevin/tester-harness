package postgres

import (
	"context"
	"strings"
	"testing"
)

func TestAuditChainNilAndClosed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	var s *ActivityEvents
	if n, err := s.SealChain(ctx, 0); n != 0 || err != nil {
		t.Errorf("SealChain nil = %d %v", n, err)
	}
	if _, err := s.VerifyChain(ctx); err == nil {
		t.Error("VerifyChain nil")
	}
	c := NewActivityEvents(covbClosedPool(t))
	if _, err := c.SealChain(ctx, 0); err == nil {
		t.Error("SealChain closed")
	}
	if _, err := c.VerifyChain(ctx); err == nil || !strings.Contains(err.Error(), "count unsealed") {
		t.Errorf("VerifyChain closed = %v", err)
	}
}

func TestAuditChainSealLimitAndFailures(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	store := NewActivityEvents(pool)
	ctx := context.Background()
	seedActivity(t, store, 5)

	if n, err := store.SealChain(ctx, 2); err != nil || n != 2 {
		t.Fatalf("SealChain(2) = %d %v", n, err)
	}
	// A second pass continues from the sealed head.
	if n, err := store.SealChain(ctx, 0); err != nil || n != 3 {
		t.Fatalf("SealChain rest = %d %v", n, err)
	}
	if n, err := store.SealChain(ctx, 0); err != nil || n != 0 {
		t.Fatalf("SealChain idle = %d %v", n, err)
	}
	v, err := store.VerifyChain(ctx)
	if err != nil || !v.Intact || v.Checked != 5 || v.HeadHash == "" || v.PrefixTruncated {
		t.Fatalf("verify = %+v %v", v, err)
	}

	// Dropping the oldest sealed rows leaves a verifiable but truncated chain.
	if _, err := pool.Exec(ctx, `DELETE FROM harness.activity_events WHERE id = (SELECT min(id) FROM harness.activity_events)`); err != nil {
		t.Fatal(err)
	}
	v, err = store.VerifyChain(ctx)
	if err != nil || !v.Intact || !v.PrefixTruncated || v.Checked != 4 {
		t.Errorf("truncated = %+v %v", v, err)
	}
	// Removing a middle row breaks the link.
	if _, err := pool.Exec(ctx, `DELETE FROM harness.activity_events WHERE id = (SELECT id FROM harness.activity_events ORDER BY id OFFSET 1 LIMIT 1)`); err != nil {
		t.Fatal(err)
	}
	v, err = store.VerifyChain(ctx)
	if err != nil || v.Intact || v.Break == nil || !strings.Contains(v.Break.Reason, "prev_hash") {
		t.Errorf("gap = %+v %v", v, err)
	}
}

func TestAuditChainSealUpdateFailure(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	store := NewActivityEvents(pool)
	ctx := context.Background()
	seedActivity(t, store, 2)
	covbFailOn(t, pool, `BEFORE UPDATE ON harness.activity_events FOR EACH ROW`)
	if n, err := store.SealChain(ctx, 0); err == nil || !strings.Contains(err.Error(), "seal chain: update") || n != 0 {
		t.Errorf("SealChain = %d %v", n, err)
	}
	var sealed int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM harness.activity_events WHERE hash IS NOT NULL`).Scan(&sealed); err != nil || sealed != 0 {
		t.Errorf("sealed after failure = %d %v", sealed, err)
	}
}
