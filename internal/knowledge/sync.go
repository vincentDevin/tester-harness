package knowledge

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"

	"go.uber.org/zap"
)

// maxConsecutiveIndexFailures stops a Sync pass that is failing on every item,
// which usually means the embedding provider is misconfigured.
const maxConsecutiveIndexFailures = 3

// SyncResult summarises one Sync pass.
type SyncResult struct {
	Changed int // items added, or whose file content changed
	Removed int // items whose file no longer exists
	Indexed int // items embedded
	Failed  int // items whose embedding failed
}

// Sync mirrors the knowledge base directory into Postgres. New and changed
// files are upserted and their stale embeddings dropped, and items whose file
// is gone are removed. With a non-nil indexer, every item that has no
// embeddings is then embedded, so a restart with unchanged files embeds
// nothing and an item whose embedding failed is retried next time.
func Sync(ctx context.Context, m *Manager, idx *Indexer) (SyncResult, error) {
	var res SyncResult
	changed, err := m.ScanKnowledgeBase()
	if err != nil {
		return res, fmt.Errorf("scan knowledge base: %w", err)
	}
	res.Changed = len(changed)
	for _, id := range changed {
		if err := m.pg.ReplaceChunks(ctx, id, nil); err != nil {
			return res, fmt.Errorf("drop stale chunks for %s: %w", id, err)
		}
	}
	if res.Removed, err = m.pruneMissing(ctx); err != nil {
		return res, err
	}
	if idx == nil {
		return res, nil
	}

	pending, err := m.pg.UnindexedItemIDs(ctx)
	if err != nil {
		return res, err
	}
	consecutive := 0
	for _, id := range pending {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		if err := idx.IndexItem(ctx, id); err != nil {
			if ctx.Err() != nil {
				return res, ctx.Err()
			}
			res.Failed++
			consecutive++
			m.logger.Warn("knowledge: failed to index item", zap.String("id", id), zap.Error(err))
			if consecutive >= maxConsecutiveIndexFailures {
				return res, fmt.Errorf("stopped after %d consecutive indexing failures: %w", consecutive, err)
			}
			continue
		}
		consecutive = 0
		res.Indexed++
	}
	return res, nil
}

// pruneMissing deletes items whose backing file no longer exists.
func (m *Manager) pruneMissing(ctx context.Context) (int, error) {
	items, _, err := m.pg.ListItems(ctx, "", 0, 0, false)
	if err != nil {
		return 0, fmt.Errorf("list knowledge items: %w", err)
	}
	removed := 0
	for _, it := range items {
		if it.FilePath == "" {
			continue
		}
		if _, err := os.Stat(it.FilePath); !errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err := m.pg.DeleteItem(ctx, it.ID); err != nil {
			return removed, fmt.Errorf("remove %s: %w", it.FilePath, err)
		}
		m.logger.Info("knowledge: removed item whose file is gone",
			zap.String("id", it.ID), zap.String("path", it.FilePath))
		removed++
	}
	return removed, nil
}
