package postgres

import (
	"context"
	"strings"
	"testing"
)

func TestTargetRefsGuards(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	if NewTargetRefs(nil) != nil {
		t.Error("NewTargetRefs(nil) must return a nil store")
	}
	var nilRefs *TargetRefs
	if _, err := nilRefs.TargetIDs(ctx, "engagement", "1"); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Errorf("nil receiver = %v, want not-configured error", err)
	}

	refs := NewTargetRefs(newTestPool(t))
	if _, err := refs.TargetIDs(ctx, "bogus", "1"); err == nil || !strings.Contains(err.Error(), "unknown reference kind") {
		t.Errorf("unknown kind = %v, want unknown reference kind", err)
	}
	if _, err := refs.TargetIDs(ctx, "job", "abc"); err == nil || !strings.Contains(err.Error(), "not an integer") {
		t.Errorf("non-integer id = %v, want not-an-integer error", err)
	}
}

func TestTargetRefsClosedPool(t *testing.T) {
	t.Parallel()
	refs := NewTargetRefs(closedPoolForStoreCov(t))
	if _, err := refs.TargetIDs(context.Background(), "target", "a.example.com"); err == nil || !strings.Contains(err.Error(), "resolve target") {
		t.Errorf("closed pool = %v, want resolve error", err)
	}
}
