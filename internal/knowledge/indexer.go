package knowledge

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	pgdb "tester-harness/internal/database/postgres"

	"github.com/google/uuid"
	"go.uber.org/zap"
)

type Indexer struct {
	pg        *pgdb.Knowledge
	embedder  *Embedder
	logger    *zap.Logger
	chunkSize int
	overlap   int
}

// The package default chunk shape: ~512 tokens per chunk (1 token ~ 4 runes)
// with a 50-token overlap when a paragraph must be split by sentence.
const (
	defaultChunkSize    = 512
	defaultChunkOverlap = 50
)

func NewIndexer(pg *pgdb.Knowledge, embedder *Embedder, logger *zap.Logger) *Indexer {
	return &Indexer{
		pg:        pg,
		embedder:  embedder,
		logger:    logger,
		chunkSize: defaultChunkSize,
		overlap:   defaultChunkOverlap,
	}
}

// ChunkText splits text into overlapping chunks with the package defaults. It
// needs no store or embedder, so the feed path can chunk fetched documentation
// when embeddings are disabled.
func ChunkText(text string) []string {
	return (&Indexer{chunkSize: defaultChunkSize, overlap: defaultChunkOverlap}).ChunkText(text)
}

func (idx *Indexer) ChunkText(text string) []string {

	chunks := idx.splitByMarkdownHeaders(text)

	result := make([]string, 0)
	for _, chunk := range chunks {
		if idx.estimateTokens(chunk) <= idx.chunkSize {
			result = append(result, chunk)
		} else {

			subChunks := idx.splitByParagraphs(chunk)
			for _, subChunk := range subChunks {
				if idx.estimateTokens(subChunk) <= idx.chunkSize {
					result = append(result, subChunk)
				} else {

					chunksWithOverlap := idx.splitBySentencesWithOverlap(subChunk)
					result = append(result, chunksWithOverlap...)
				}
			}
		}
	}

	return result
}

func (idx *Indexer) splitByMarkdownHeaders(text string) []string {

	headerRegex := regexp.MustCompile(`(?m)^#{1,6}\s+.+$`)

	matches := headerRegex.FindAllStringIndex(text, -1)
	if len(matches) == 0 {
		return []string{text}
	}

	chunks := make([]string, 0)
	lastPos := 0

	for _, match := range matches {
		start := match[0]
		if start > lastPos {
			chunks = append(chunks, strings.TrimSpace(text[lastPos:start]))
		}
		lastPos = start
	}

	if lastPos < len(text) {
		chunks = append(chunks, strings.TrimSpace(text[lastPos:]))
	}

	result := make([]string, 0)
	for _, chunk := range chunks {
		if strings.TrimSpace(chunk) != "" {
			result = append(result, chunk)
		}
	}

	if len(result) == 0 {
		return []string{text}
	}

	return result
}

func (idx *Indexer) splitByParagraphs(text string) []string {
	paragraphs := strings.Split(text, "\n\n")
	result := make([]string, 0)
	for _, p := range paragraphs {
		if strings.TrimSpace(p) != "" {
			result = append(result, strings.TrimSpace(p))
		}
	}
	return result
}

func (idx *Indexer) splitBySentences(text string) []string {

	sentenceRegex := regexp.MustCompile(`[.!?]+\s+`)
	sentences := sentenceRegex.Split(text, -1)
	result := make([]string, 0)
	for _, s := range sentences {
		if strings.TrimSpace(s) != "" {
			result = append(result, strings.TrimSpace(s))
		}
	}
	return result
}

func (idx *Indexer) splitBySentencesWithOverlap(text string) []string {
	if idx.overlap <= 0 {

		return idx.splitBySentencesSimple(text)
	}

	sentences := idx.splitBySentences(text)
	if len(sentences) == 0 {
		return []string{}
	}

	result := make([]string, 0)
	currentChunk := ""

	for _, sentence := range sentences {
		testChunk := currentChunk
		if testChunk != "" {
			testChunk += "\n"
		}
		testChunk += sentence

		testTokens := idx.estimateTokens(testChunk)

		if testTokens > idx.chunkSize && currentChunk != "" {

			result = append(result, currentChunk)

			overlapText := idx.extractLastTokens(currentChunk, idx.overlap)
			if overlapText != "" {

				currentChunk = overlapText + "\n" + sentence
			} else {

				currentChunk = sentence
			}
		} else {
			currentChunk = testChunk
		}
	}

	if strings.TrimSpace(currentChunk) != "" {
		result = append(result, currentChunk)
	}

	filtered := make([]string, 0)
	for _, chunk := range result {
		if strings.TrimSpace(chunk) != "" {
			filtered = append(filtered, chunk)
		}
	}

	return filtered
}

func (idx *Indexer) splitBySentencesSimple(text string) []string {
	sentences := idx.splitBySentences(text)
	result := make([]string, 0)
	currentChunk := ""

	for _, sentence := range sentences {
		testChunk := currentChunk
		if testChunk != "" {
			testChunk += "\n"
		}
		testChunk += sentence

		if idx.estimateTokens(testChunk) > idx.chunkSize && currentChunk != "" {
			result = append(result, currentChunk)
			currentChunk = sentence
		} else {
			currentChunk = testChunk
		}
	}
	if currentChunk != "" {
		result = append(result, currentChunk)
	}

	return result
}

func (idx *Indexer) extractLastTokens(text string, tokenCount int) string {
	if tokenCount <= 0 || text == "" {
		return ""
	}

	charCount := tokenCount * 4
	runes := []rune(text)

	if len(runes) <= charCount {
		return text
	}

	startPos := len(runes) - charCount
	extracted := string(runes[startPos:])

	sentenceBoundary := regexp.MustCompile(`[.!?]+\s+`)
	matches := sentenceBoundary.FindStringIndex(extracted)
	if len(matches) > 0 && matches[0] > 0 {

		extracted = extracted[matches[0]:]
	}

	return strings.TrimSpace(extracted)
}

func (idx *Indexer) estimateTokens(text string) int {
	return len([]rune(text)) / 4
}

// IndexItem chunks an item and replaces its stored chunks with freshly
// embedded ones. Any embedding failure aborts the item and leaves its stored
// chunks untouched.
func (idx *Indexer) IndexItem(ctx context.Context, itemID string) error {
	item, err := idx.pg.GetItem(ctx, itemID)
	if err != nil {
		return fmt.Errorf("failed to retrieve knowledge base item: %w", err)
	}

	chunks := idx.ChunkText(item.Content)
	inserts := make([]pgdb.ChunkInsert, 0, len(chunks))
	for i, chunk := range chunks {
		textForEmbedding := fmt.Sprintf("[Risk Type: %s] [Title: %s]\n%s", item.Category, item.Title, chunk)
		embedding, err := idx.embedder.EmbedText(ctx, textForEmbedding)
		if err != nil {
			return fmt.Errorf("embed chunk %d of %d: %w", i+1, len(chunks), err)
		}
		inserts = append(inserts, pgdb.ChunkInsert{
			ID:         uuid.New().String(),
			ChunkIndex: i,
			ChunkText:  chunk,
			Embedding:  embedding,
		})
	}

	if err := idx.pg.ReplaceChunks(ctx, itemID, inserts); err != nil {
		return fmt.Errorf("failed to write chunks: %w", err)
	}
	idx.logger.Info("Knowledge base item indexed", zap.String("itemId", itemID), zap.Int("chunks", len(inserts)))
	return nil
}
