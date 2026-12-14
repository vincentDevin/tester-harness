package postgres

import (
	"context"
	"strings"
	"testing"
)

// A failed read of the chain head must abort sealing; carrying on from an
// empty head would start a second chain.
func TestSealChainFailsWhenHeadUnreadable(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	store := NewActivityEvents(pool)
	ctx := context.Background()
	seedActivity(t, store, 2)
	if _, err := pool.Exec(ctx, `ALTER TABLE harness.activity_events RENAME COLUMN hash TO hash_old`); err != nil {
		t.Fatal(err)
	}
	n, err := store.SealChain(ctx, 0)
	if err == nil || !strings.Contains(err.Error(), "read head") || n != 0 {
		t.Errorf("SealChain = %d, %v; want a head read error", n, err)
	}
}
