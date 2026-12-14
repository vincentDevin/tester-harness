package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pgvector/pgvector-go"
)

type Knowledge struct {
	pool *Pool
}

func NewKnowledge(pool *Pool) *Knowledge {
	if pool == nil {
		return nil
	}
	return &Knowledge{pool: pool}
}

func (k *Knowledge) checkReady() error {
	if k == nil {
		return errors.New("knowledge store: postgres not configured")
	}
	return nil
}

type KnowledgeItem struct {
	ID          string
	Category    string
	Title       string
	FilePath    string
	Content     string
	ContentHash string
	Source      string    // the feed source, for a fetched item
	SourceURL   string    // the page a fetched item came from
	FetchedAt   time.Time // when the page was fetched; zero for a file item
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// timeOrNull stores a zero time as SQL NULL, so a filesystem item has no fetch
// time instead of the zero year.
func timeOrNull(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t
}

// timeFromNull turns a scanned nullable timestamptz into the zero time when it
// was NULL.
func timeFromNull(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return *t
}

func (k *Knowledge) CreateItem(ctx context.Context, item KnowledgeItem) error {
	if err := k.checkReady(); err != nil {
		return err
	}
	if item.CreatedAt.IsZero() {
		item.CreatedAt = time.Now()
	}
	if item.UpdatedAt.IsZero() {
		item.UpdatedAt = item.CreatedAt
	}
	const q = `
		INSERT INTO harness.knowledge_items
			(id, category, title, file_path, content, content_hash, source, source_url, fetched_at, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
	`
	_, err := k.pool.Exec(ctx, q, item.ID, item.Category, item.Title, item.FilePath, item.Content, item.ContentHash,
		item.Source, item.SourceURL, timeOrNull(item.FetchedAt), item.CreatedAt, item.UpdatedAt)
	if err != nil {
		return fmt.Errorf("insert knowledge item: %w", err)
	}
	return nil
}

func (k *Knowledge) UpsertItemByPath(ctx context.Context, item KnowledgeItem) (*KnowledgeItem, bool, error) {
	if err := k.checkReady(); err != nil {
		return nil, false, err
	}
	now := time.Now()
	const sel = `
		SELECT id, content, content_hash, created_at
		FROM harness.knowledge_items
		WHERE file_path = $1
	`
	var existingID, existingContent, existingHash string
	var existingCreatedAt time.Time
	err := k.pool.QueryRow(ctx, sel, item.FilePath).Scan(&existingID, &existingContent, &existingHash, &existingCreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		if item.ID == "" {
			return nil, false, errors.New("upsert: id required for new items")
		}
		item.CreatedAt = now
		item.UpdatedAt = now
		if err := k.CreateItem(ctx, item); err != nil {
			return nil, false, err
		}
		created := item
		return &created, true, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("lookup by path: %w", err)
	}

	changed := existingHash != item.ContentHash || existingContent != item.Content
	if !changed {
		return &KnowledgeItem{
			ID:          existingID,
			Category:    item.Category,
			Title:       item.Title,
			FilePath:    item.FilePath,
			Content:     existingContent,
			ContentHash: existingHash,
			CreatedAt:   existingCreatedAt,
			UpdatedAt:   existingCreatedAt,
		}, false, nil
	}

	const upd = `
		UPDATE harness.knowledge_items
		SET category = $1, title = $2, content = $3, content_hash = $4, updated_at = $5
		WHERE id = $6
	`
	if _, err := k.pool.Exec(ctx, upd, item.Category, item.Title, item.Content, item.ContentHash, now, existingID); err != nil {
		return nil, false, fmt.Errorf("update item: %w", err)
	}
	return &KnowledgeItem{
		ID:          existingID,
		Category:    item.Category,
		Title:       item.Title,
		FilePath:    item.FilePath,
		Content:     item.Content,
		ContentHash: item.ContentHash,
		CreatedAt:   existingCreatedAt,
		UpdatedAt:   now,
	}, true, nil
}

// UpsertFetchedItem stores a fetched documentation item keyed by its source
// URL. A page is inserted when first seen; a re-pull updates the mutable fields
// only when its content_hash or content changed, and otherwise returns the
// existing row unchanged. The ID is required for a new item.
func (k *Knowledge) UpsertFetchedItem(ctx context.Context, item KnowledgeItem) (*KnowledgeItem, bool, error) {
	if err := k.checkReady(); err != nil {
		return nil, false, err
	}
	if item.SourceURL == "" {
		return nil, false, errors.New("upsert fetched: source_url required")
	}
	now := time.Now()
	const sel = `
		SELECT id, content, content_hash, created_at
		FROM harness.knowledge_items
		WHERE source_url = $1
	`
	var existingID, existingContent, existingHash string
	var existingCreatedAt time.Time
	err := k.pool.QueryRow(ctx, sel, item.SourceURL).Scan(&existingID, &existingContent, &existingHash, &existingCreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		if item.ID == "" {
			return nil, false, errors.New("upsert fetched: id required for new items")
		}
		item.CreatedAt = now
		item.UpdatedAt = now
		if err := k.CreateItem(ctx, item); err != nil {
			return nil, false, err
		}
		created := item
		return &created, true, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("lookup by source url: %w", err)
	}

	changed := existingHash != item.ContentHash || existingContent != item.Content
	if !changed {
		return &KnowledgeItem{
			ID:          existingID,
			Category:    item.Category,
			Title:       item.Title,
			Content:     existingContent,
			ContentHash: existingHash,
			Source:      item.Source,
			SourceURL:   item.SourceURL,
			FetchedAt:   item.FetchedAt,
			CreatedAt:   existingCreatedAt,
			UpdatedAt:   existingCreatedAt,
		}, false, nil
	}

	const upd = `
		UPDATE harness.knowledge_items
		SET category = $1, title = $2, content = $3, content_hash = $4,
			source = $5, fetched_at = $6, updated_at = $7
		WHERE id = $8
	`
	if _, err := k.pool.Exec(ctx, upd, item.Category, item.Title, item.Content, item.ContentHash,
		item.Source, timeOrNull(item.FetchedAt), now, existingID); err != nil {
		return nil, false, fmt.Errorf("update fetched item: %w", err)
	}
	return &KnowledgeItem{
		ID:          existingID,
		Category:    item.Category,
		Title:       item.Title,
		Content:     item.Content,
		ContentHash: item.ContentHash,
		Source:      item.Source,
		SourceURL:   item.SourceURL,
		FetchedAt:   item.FetchedAt,
		CreatedAt:   existingCreatedAt,
		UpdatedAt:   now,
	}, true, nil
}

func (k *Knowledge) GetItem(ctx context.Context, id string) (*KnowledgeItem, error) {
	if err := k.checkReady(); err != nil {
		return nil, err
	}
	const q = `
		SELECT id, category, title, file_path, content, content_hash, source, source_url, fetched_at, created_at, updated_at
		FROM harness.knowledge_items
		WHERE id = $1
	`
	var it KnowledgeItem
	var fetchedAt *time.Time
	err := k.pool.QueryRow(ctx, q, id).Scan(&it.ID, &it.Category, &it.Title, &it.FilePath, &it.Content, &it.ContentHash,
		&it.Source, &it.SourceURL, &fetchedAt, &it.CreatedAt, &it.UpdatedAt)
	it.FetchedAt = timeFromNull(fetchedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("knowledge item %s %w", id, ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("get item: %w", err)
	}
	return &it, nil
}

func (k *Knowledge) DeleteItem(ctx context.Context, id string) error {
	if err := k.checkReady(); err != nil {
		return err
	}
	if _, err := k.pool.Exec(ctx, "DELETE FROM harness.knowledge_items WHERE id = $1", id); err != nil {
		return fmt.Errorf("delete item: %w", err)
	}
	return nil
}

// UnindexedItemIDs returns the items that have no embedded chunk, oldest first.
func (k *Knowledge) UnindexedItemIDs(ctx context.Context) ([]string, error) {
	if err := k.checkReady(); err != nil {
		return nil, err
	}
	return collect(ctx, k.pool, "list unindexed items", func(r pgx.Row) (id string, err error) {
		err = r.Scan(&id)
		return id, err
	}, `
		SELECT i.id FROM harness.knowledge_items i
		WHERE NOT EXISTS (
			SELECT 1 FROM harness.knowledge_chunks c
			WHERE c.item_id = i.id AND c.embedding IS NOT NULL
		)
		ORDER BY i.created_at, i.id
	`)
}

func (k *Knowledge) ListItems(ctx context.Context, category string, limit, offset int, includeContent bool) ([]*KnowledgeItem, int, error) {
	if err := k.checkReady(); err != nil {
		return nil, 0, err
	}
	args := []any{}
	where := ""
	if category != "" {
		args = append(args, category)
		where = " WHERE category = $1"
	}
	var total int
	if err := k.pool.QueryRow(ctx, "SELECT COUNT(*) FROM harness.knowledge_items"+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count items: %w", err)
	}

	contentExpr := "''"
	if includeContent {
		contentExpr = "content"
	}
	q := fmt.Sprintf(`
		SELECT id, category, title, file_path, %s, content_hash, source, source_url, fetched_at, created_at, updated_at
		FROM harness.knowledge_items%s
		ORDER BY category, title
	`, contentExpr, where)
	if limit > 0 {
		args = append(args, limit)
		q += fmt.Sprintf(" LIMIT $%d", len(args))
	}
	if offset > 0 {
		args = append(args, offset)
		q += fmt.Sprintf(" OFFSET $%d", len(args))
	}

	out, err := collect(ctx, k.pool, "list items", func(r pgx.Row) (*KnowledgeItem, error) {
		var it KnowledgeItem
		var fetchedAt *time.Time
		err := r.Scan(&it.ID, &it.Category, &it.Title, &it.FilePath, &it.Content, &it.ContentHash,
			&it.Source, &it.SourceURL, &fetchedAt, &it.CreatedAt, &it.UpdatedAt)
		it.FetchedAt = timeFromNull(fetchedAt)
		return &it, err
	}, q, args...)
	if err != nil {
		return nil, 0, err
	}
	return out, total, nil
}

func (k *Knowledge) GetCategories(ctx context.Context) ([]string, error) {
	if err := k.checkReady(); err != nil {
		return nil, err
	}
	return collect(ctx, k.pool, "list categories", func(r pgx.Row) (c string, err error) {
		err = r.Scan(&c)
		return c, err
	}, `SELECT DISTINCT category FROM harness.knowledge_items ORDER BY category`)
}

type KnowledgeChunk struct {
	ID         string
	ItemID     string
	ChunkIndex int
	ChunkText  string
	Embedding  []float32
	CreatedAt  time.Time
}

type ChunkInsert struct {
	ID         string
	ChunkIndex int
	ChunkText  string
	Embedding  []float32
}

func (k *Knowledge) ReplaceChunks(ctx context.Context, itemID string, chunks []ChunkInsert) error {
	if err := k.checkReady(); err != nil {
		return err
	}
	tx, err := k.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `DELETE FROM harness.knowledge_chunks WHERE item_id = $1`, itemID); err != nil {
		return fmt.Errorf("clear chunks: %w", err)
	}
	for _, c := range chunks {
		var emb any
		if len(c.Embedding) > 0 {
			emb = pgvector.NewVector(c.Embedding)
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO harness.knowledge_chunks
				(id, item_id, chunk_index, chunk_text, embedding)
			VALUES ($1, $2, $3, $4, $5)
		`, c.ID, itemID, c.ChunkIndex, c.ChunkText, emb); err != nil {
			return fmt.Errorf("insert chunk: %w", err)
		}
	}
	return tx.Commit(ctx)
}

func (k *Knowledge) LoadChunksForItem(ctx context.Context, itemID string) ([]*KnowledgeChunk, error) {
	if err := k.checkReady(); err != nil {
		return nil, err
	}
	return collect(ctx, k.pool, "load chunks", func(r pgx.Row) (*KnowledgeChunk, error) {
		var c KnowledgeChunk
		var v *pgvector.Vector
		if err := r.Scan(&c.ID, &c.ItemID, &c.ChunkIndex, &c.ChunkText, &v, &c.CreatedAt); err != nil {
			return nil, err
		}
		if v != nil {
			c.Embedding = v.Slice()
		}
		return &c, nil
	}, `
		SELECT id, item_id, chunk_index, chunk_text, embedding, created_at
		FROM harness.knowledge_chunks
		WHERE item_id = $1
		ORDER BY chunk_index
	`, itemID)
}

type SearchHit struct {
	ChunkID    string
	ItemID     string
	ChunkIndex int
	ChunkText  string
	Embedding  []float32
	Category   string
	Title      string
	Source     string
	SourceURL  string
	Similarity float64
}

func (k *Knowledge) VectorSearch(ctx context.Context, query []float32, category string, topK int) ([]*SearchHit, error) {
	if err := k.checkReady(); err != nil {
		return nil, err
	}
	if len(query) == 0 {
		return nil, errors.New("query embedding is empty")
	}
	if topK <= 0 {
		topK = 5
	}

	args := []any{pgvector.NewVector(query)}
	where := ""
	if strings.TrimSpace(category) != "" {
		args = append(args, category)
		where = " WHERE i.category = $2"
	}
	args = append(args, topK)
	q := fmt.Sprintf(`
		SELECT
			c.id, c.item_id, c.chunk_index, c.chunk_text, c.embedding,
			i.category, i.title, i.source, i.source_url,
			1 - (c.embedding <=> $1) AS similarity
		FROM harness.knowledge_chunks c
		JOIN harness.knowledge_items i ON i.id = c.item_id
		%s
		ORDER BY c.embedding <=> $1
		LIMIT $%d
	`, where, len(args))

	return collect(ctx, k.pool, "vector search", func(r pgx.Row) (*SearchHit, error) {
		var h SearchHit
		var v *pgvector.Vector
		if err := r.Scan(&h.ChunkID, &h.ItemID, &h.ChunkIndex, &h.ChunkText, &v,
			&h.Category, &h.Title, &h.Source, &h.SourceURL, &h.Similarity); err != nil {
			return nil, err
		}
		if v != nil {
			h.Embedding = v.Slice()
		}
		return &h, nil
	}, q, args...)
}
