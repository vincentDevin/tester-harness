package serve

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"

	"tester-harness/internal/evidence"
)

type fakePruner struct {
	mu    sync.Mutex
	calls []evidence.PruneOptions
	err   error
}

func (p *fakePruner) Prune(o evidence.PruneOptions) (evidence.PruneStats, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls = append(p.calls, o)
	return evidence.PruneStats{Deleted: 1}, p.err
}

func (p *fakePruner) count() int { p.mu.Lock(); defer p.mu.Unlock(); return len(p.calls) }

type fakeCited struct {
	set               map[string]struct{}
	setErr, forgetErr error
	forgot            int
}

func (c *fakeCited) CitedSet(context.Context) (map[string]struct{}, error) { return c.set, c.setErr }
func (c *fakeCited) ForgetUncited(_ context.Context, _ time.Duration) (int64, error) {
	c.forgot++
	return 1, c.forgetErr
}

func TestEvidenceRetentionPass(t *testing.T) {
	t.Parallel()
	ctx, log := context.Background(), zap.NewNop()

	p, c := &fakePruner{}, &fakeCited{set: map[string]struct{}{"aa": {}}}
	evidenceRetentionPass(ctx, p, c, time.Hour, 1<<20, log)
	if p.count() != 1 || c.forgot != 1 {
		t.Fatalf("one pass prunes once and forgets once: %d %d", p.count(), c.forgot)
	}
	o := p.calls[0]
	if o.MaxAge != time.Hour || o.MaxTotalBytes != 1<<20 || o.MinAge != evidenceMinAge || !o.InUse("aa") || o.InUse("bb") {
		t.Errorf("prune options = %+v", o)
	}

	// Without the cited set nothing is pruned.
	p, c = &fakePruner{}, &fakeCited{setErr: errors.New("db down")}
	evidenceRetentionPass(ctx, p, c, time.Hour, 0, log)
	if p.count() != 0 || c.forgot != 0 {
		t.Error("a pass without the cited set must prune nothing")
	}
	// A failed prune does not go on to forget.
	p, c = &fakePruner{err: errors.New("disk")}, &fakeCited{}
	evidenceRetentionPass(ctx, p, c, time.Hour, 0, log)
	if c.forgot != 0 {
		t.Error("a failed prune must not forget index rows")
	}
	// A failed forget is logged, not fatal.
	evidenceRetentionPass(ctx, &fakePruner{}, &fakeCited{forgetErr: errors.New("db")}, time.Hour, 0, log)
}

func TestEvidenceRetentionLoopRunsUntilCancelled(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	p := &fakePruner{}
	done := make(chan struct{})
	go func() {
		evidenceRetentionLoop(ctx, p, &fakeCited{}, time.Hour, 0, 5*time.Millisecond, zap.NewNop())
		close(done)
	}()
	deadline := time.After(5 * time.Second)
	for p.count() < 2 {
		select {
		case <-deadline:
			t.Fatal("the loop never ticked")
		case <-time.After(5 * time.Millisecond):
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the loop did not stop on cancel")
	}
}
