package builtin

import (
	"context"
	"testing"

	"tester-harness/internal/proof"
)

// An attempt that failed while the operator held or aborted the engagement
// was stopped by the operator, whatever the output shows.
func TestAttributeAttemptHoldAndAbort(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool := covAPool(t)
	d := exploitDeps{engagements: covAEngagements(pool)}
	_, held := covABound(t, pool, "cause-hold", "shop.example.com", `{}`)
	_, aborted := covABound(t, pool, "cause-abort", "shop.example.com", `{}`)
	_, running := covABound(t, pool, "cause-running", "shop.example.com", `{}`)
	if _, err := pool.Exec(ctx, `UPDATE harness.engagements SET held_at = now(), hold_reason = 'pause', held_by = 'op' WHERE id = $1`, held.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE harness.engagements SET status = 'aborted', finished_at = now() WHERE id = $1`, aborted.ID); err != nil {
		t.Fatal(err)
	}
	// The same killed run with the same output, on three engagements.
	killed := fakeRefusal{failed: true}
	for id, want := range map[int64]attribution{
		held.ID:    {cause: proof.CausePolicy, basis: "operator:hold"},
		aborted.ID: {cause: proof.CausePolicy, basis: "operator:abort"},
		running.ID: {cause: proof.CauseTargetUnreachable, basis: "signature:refused"},
	} {
		if got := attributeAttempt(ctx, d, id, killed, nil, "Connection refused"); got.cause != want.cause || got.basis != want.basis {
			t.Errorf("engagement %d: %s %q, want %s %q", id, got.cause, got.basis, want.cause, want.basis)
		}
	}
}
