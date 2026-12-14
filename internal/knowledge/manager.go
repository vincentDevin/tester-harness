// Package knowledge stores, indexes and retrieves the harness's knowledge base.
// Manager owns knowledge items on disk and in Postgres, Indexer chunks their
// content and persists embeddings produced by Embedder (via an OpenAI-compatible
// API), and Retriever answers queries with hybrid vector + BM25 search over the
// stored chunks.
package knowledge

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	pgdb "tester-harness/internal/database/postgres"

	"github.com/google/uuid"
	"go.uber.org/zap"
)

type Manager struct {
	pg       *pgdb.Knowledge
	basePath string
	logger   *zap.Logger
}

func NewManager(pg *pgdb.Knowledge, basePath string, logger *zap.Logger) *Manager {
	return &Manager{
		pg:       pg,
		basePath: basePath,
		logger:   logger,
	}
}

func (m *Manager) ScanKnowledgeBase() ([]string, error) {
	if m.basePath == "" {
		return nil, fmt.Errorf("knowledge base path not configured")
	}
	if err := os.MkdirAll(m.basePath, 0o750); err != nil {
		return nil, fmt.Errorf("failed to create knowledge base directory: %w", err)
	}

	// Files are read through a root on the knowledge directory, so a file
	// swapped for a symlink during the walk can't pull in anything outside it.
	root, err := os.OpenRoot(m.basePath)
	if err != nil {
		return nil, fmt.Errorf("open knowledge base directory: %w", err)
	}
	defer root.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	var itemsToIndex []string
	err = filepath.WalkDir(m.basePath, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(strings.ToLower(path), ".md") {
			return nil
		}

		relPath, err := filepath.Rel(m.basePath, path)
		if err != nil {
			return err
		}

		parts := strings.Split(relPath, string(filepath.Separator))
		category := "Uncategorized"
		if len(parts) > 1 {
			category = parts[0]
		}
		base := filepath.Base(path)
		title := base[:len(base)-len(".md")]

		content, err := root.ReadFile(relPath)
		if err != nil {
			m.logger.Warn("Failed to read knowledge base file", zap.String("path", path), zap.Error(err))
			return nil
		}
		hash := contentHash(content)

		item, changed, err := m.pg.UpsertItemByPath(ctx, pgdb.KnowledgeItem{
			ID:          uuid.New().String(),
			Category:    category,
			Title:       title,
			FilePath:    path,
			Content:     string(content),
			ContentHash: hash,
		})
		if err != nil {
			return fmt.Errorf("upsert %s: %w", path, err)
		}
		if changed {
			itemsToIndex = append(itemsToIndex, item.ID)
			m.logger.Info("Knowledge item added or updated",
				zap.String("id", item.ID),
				zap.String("title", item.Title),
				zap.String("category", item.Category),
			)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return itemsToIndex, nil
}

func (m *Manager) GetCategories() ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return m.pg.GetCategories(ctx)
}

func contentHash(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
