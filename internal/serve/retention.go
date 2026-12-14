package serve

import (
	"context"
	"time"

	"go.uber.org/zap"

	"tester-harness/internal/evidence"
)

// evidenceMinAge protects a blob written moments ago: the row that cites it
// may not have committed yet.
const evidenceMinAge = time.Hour

type evidencePruner interface {
	Prune(evidence.PruneOptions) (evidence.PruneStats, error)
}

type citedEvidence interface {
	CitedSet(ctx context.Context) (map[string]struct{}, error)
	ForgetUncited(ctx context.Context, minAge time.Duration) (int64, error)
}

// evidenceRetentionLoop prunes the blobs nothing cites once they are older
// than maxAge, or while the store is over maxBytes. It runs once at start and
// then every interval, until ctx ends.
func evidenceRetentionLoop(ctx context.Context, store evidencePruner, index citedEvidence, maxAge time.Duration, maxBytes int64, interval time.Duration, log *zap.Logger) {
	evidenceRetentionPass(ctx, store, index, maxAge, maxBytes, log)
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			evidenceRetentionPass(ctx, store, index, maxAge, maxBytes, log)
		}
	}
}

// evidenceRetentionPass is one pruning cycle. Without the set of cited blobs
// it prunes nothing.
func evidenceRetentionPass(ctx context.Context, store evidencePruner, index citedEvidence, maxAge time.Duration, maxBytes int64, log *zap.Logger) {
	cited, err := index.CitedSet(ctx)
	if err != nil {
		log.Warn("evidence retention: cited set unavailable; nothing pruned", zap.Error(err))
		return
	}
	st, err := store.Prune(evidence.PruneOptions{
		MaxAge: maxAge, MaxTotalBytes: maxBytes, MinAge: evidenceMinAge,
		InUse: func(sha string) bool { _, ok := cited[sha]; return ok },
	})
	if err != nil {
		log.Warn("evidence retention: prune failed", zap.Error(err))
		return
	}
	forgotten, err := index.ForgetUncited(ctx, evidenceMinAge)
	if err != nil {
		log.Warn("evidence retention: forgetting uncited blobs failed", zap.Error(err))
	}
	log.Info("evidence retention",
		zap.Int("deleted", st.Deleted), zap.Int64("freed_bytes", st.FreedBytes),
		zap.Int("kept_cited", st.KeptInUse), zap.Int64("forgotten", forgotten))
}
