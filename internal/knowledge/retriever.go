package knowledge

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	pgdb "tester-harness/internal/database/postgres"

	"go.uber.org/zap"
)

type Retriever struct {
	pg       *pgdb.Knowledge
	embedder *Embedder
	config   *RetrievalConfig
	logger   *zap.Logger
}

type RetrievalConfig struct {
	TopK                int
	SimilarityThreshold float64
	HybridWeight        float64

	CandidatePoolSize int
}

func NewRetriever(pg *pgdb.Knowledge, embedder *Embedder, config *RetrievalConfig, logger *zap.Logger) *Retriever {
	return &Retriever{
		pg:       pg,
		embedder: embedder,
		config:   config,
		logger:   logger,
	}
}

func (r *Retriever) bm25Score(query, text string) float64 {
	queryTerms := strings.Fields(strings.ToLower(query))
	if len(queryTerms) == 0 {
		return 0.0
	}

	textLower := strings.ToLower(text)
	textTerms := strings.Fields(textLower)
	if len(textTerms) == 0 {
		return 0.0
	}

	k1 := 1.5
	b := 0.75
	avgDocLength := 100.0
	docLength := float64(len(textTerms))

	score := 0.0
	for _, term := range queryTerms {

		termFreq := 0
		for _, textTerm := range textTerms {
			if textTerm == term {
				termFreq++
			}
		}

		if termFreq > 0 {

			tf := float64(termFreq)
			lengthNorm := 1 - b + b*(docLength/avgDocLength)
			tfScore := tf / (tf + k1*lengthNorm)

			idfWeight := 1.0
			if len(term) > 2 {

				idfWeight = 1.0 + math.Log(1.0+float64(len(term))/10.0)
			}

			score += tfScore * idfWeight
		}
	}

	if len(queryTerms) > 0 {
		score /= float64(len(queryTerms))
	}

	return math.Min(score, 1.0)
}

func (r *Retriever) Search(ctx context.Context, req *SearchRequest) ([]*RetrievalResult, error) {
	if req.Query == "" {
		return nil, fmt.Errorf("query cannot be empty")
	}

	topK := req.TopK
	if topK <= 0 {
		topK = r.config.TopK
	}
	if topK == 0 {
		topK = 5
	}

	threshold := req.Threshold
	if threshold <= 0 {
		threshold = r.config.SimilarityThreshold
	}
	if threshold == 0 {
		threshold = 0.7
	}

	queryText := req.Query
	if req.RiskType != "" {
		queryText = fmt.Sprintf("[Risk Type: %s] %s", req.RiskType, req.Query)
	}
	queryEmbedding, err := r.embedder.EmbedText(ctx, queryText)
	if err != nil {
		return nil, fmt.Errorf("failed to vectorize query: %w", err)
	}

	candidatePoolSize := r.config.CandidatePoolSize
	if candidatePoolSize <= 0 {
		candidatePoolSize = topK * 10
		if candidatePoolSize < 50 {
			candidatePoolSize = 50
		}
	}
	hits, err := r.pg.VectorSearch(ctx, queryEmbedding, req.RiskType, candidatePoolSize)
	if err != nil {
		return nil, fmt.Errorf("failed to query vectors: %w", err)
	}

	type candidate struct {
		chunk                 *KnowledgeChunk
		item                  *KnowledgeItem
		similarity            float64
		bm25Score             float64
		hasStrongKeywordMatch bool
		hybridScore           float64
	}

	candidates := make([]candidate, 0, len(hits))
	for _, h := range hits {

		if h.Similarity < 0.1 {
			continue
		}

		chunkBM25 := r.bm25Score(req.Query, h.ChunkText)
		categoryBM25 := r.bm25Score(req.Query, h.Category)
		titleBM25 := r.bm25Score(req.Query, h.Title)
		hasStrongKeywordMatch := categoryBM25 > 0.3 || titleBM25 > 0.3
		bm25Score := math.Max(math.Max(chunkBM25, categoryBM25), titleBM25)

		chunk := &KnowledgeChunk{
			ID:         h.ChunkID,
			ItemID:     h.ItemID,
			ChunkIndex: h.ChunkIndex,
			ChunkText:  h.ChunkText,
			Embedding:  h.Embedding,
		}
		item := &KnowledgeItem{
			ID:        h.ItemID,
			Category:  h.Category,
			Title:     h.Title,
			Source:    h.Source,
			SourceURL: h.SourceURL,
		}

		candidates = append(candidates, candidate{
			chunk:                 chunk,
			item:                  item,
			similarity:            h.Similarity,
			bm25Score:             bm25Score,
			hasStrongKeywordMatch: hasStrongKeywordMatch,
		})
	}

	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].similarity > candidates[j].similarity
	})

	filteredCandidates := make([]candidate, 0)

	hasAnyKeywordMatch := false
	for _, cand := range candidates {
		if cand.hasStrongKeywordMatch {
			hasAnyKeywordMatch = true
			break
		}
	}

	maxSimilarity := 0.0
	if len(candidates) > 0 {
		maxSimilarity = candidates[0].similarity
	}

	strictMode := threshold >= 0.8

	effectiveThreshold := threshold
	if !strictMode && !hasAnyKeywordMatch {

		effectiveThreshold = math.Max(threshold*0.85, 0.6)
		r.logger.Debug("Possible cross-language query detected, using relaxed threshold",
			zap.Float64("originalThreshold", threshold),
			zap.Float64("effectiveThreshold", effectiveThreshold),
		)
	} else if strictMode {

		r.logger.Debug("Strict mode: strictly obeying user-set threshold",
			zap.Float64("threshold", threshold),
			zap.Bool("hasKeywordMatch", hasAnyKeywordMatch),
		)
	}
	for _, cand := range candidates {
		if cand.similarity >= effectiveThreshold {

			filteredCandidates = append(filteredCandidates, cand)
		} else if !strictMode && cand.hasStrongKeywordMatch {

			relaxedThreshold := math.Max(effectiveThreshold*0.85, 0.55)
			if cand.similarity >= relaxedThreshold {
				filteredCandidates = append(filteredCandidates, cand)
			}
		}

	}

	switch {
	case len(filteredCandidates) == 0 && len(candidates) > 0 && !strictMode:
		minAcceptableSimilarity := 0.55
		if maxSimilarity >= minAcceptableSimilarity {
			r.logger.Debug("No results after filtering, but max similarity is acceptable, returning Top-K results",
				zap.Int("totalCandidates", len(candidates)),
				zap.Float64("maxSimilarity", maxSimilarity),
				zap.Float64("effectiveThreshold", effectiveThreshold),
			)
			maxResults := topK
			if len(candidates) < maxResults {
				maxResults = len(candidates)
			}

			for _, cand := range candidates {
				if cand.similarity >= minAcceptableSimilarity && len(filteredCandidates) < maxResults {
					filteredCandidates = append(filteredCandidates, cand)
				}
			}
		} else {
			r.logger.Debug("No results after filtering and max similarity too low, returning empty results",
				zap.Int("totalCandidates", len(candidates)),
				zap.Float64("maxSimilarity", maxSimilarity),
				zap.Float64("minAcceptableSimilarity", minAcceptableSimilarity),
			)
		}
	case len(filteredCandidates) == 0 && strictMode:
		r.logger.Debug("Strict mode: no results after filtering, strictly obeying threshold, returning empty results",
			zap.Float64("threshold", threshold),
			zap.Float64("maxSimilarity", maxSimilarity),
		)
	case len(filteredCandidates) > topK:
		filteredCandidates = filteredCandidates[:topK]
	}

	candidates = filteredCandidates

	hybridWeight := r.config.HybridWeight

	if hybridWeight < 0 || hybridWeight > 1 {
		r.logger.Warn("Hybrid weight out of range, using default 0.7",
			zap.Float64("provided", hybridWeight))
		hybridWeight = 0.7
	}

	for i := range candidates {
		normalizedBM25 := math.Min(candidates[i].bm25Score, 1.0)
		candidates[i].hybridScore = hybridWeight*candidates[i].similarity + (1-hybridWeight)*normalizedBM25

		if i < 3 {
			r.logger.Debug("Hybrid score calculation",
				zap.Int("index", i),
				zap.Float64("similarity", candidates[i].similarity),
				zap.Float64("bm25Score", candidates[i].bm25Score),
				zap.Float64("normalizedBM25", normalizedBM25),
				zap.Float64("hybridWeight", hybridWeight),
				zap.Float64("hybridScore", candidates[i].hybridScore))
		}
	}

	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].hybridScore > candidates[j].hybridScore
	})

	results := make([]*RetrievalResult, len(candidates))
	for i, cand := range candidates {
		results[i] = &RetrievalResult{
			Chunk:      cand.chunk,
			Item:       cand.item,
			Similarity: cand.similarity,
			Score:      cand.hybridScore,
		}
	}

	results = r.expandContext(ctx, results)

	return results, nil
}

func (r *Retriever) expandContext(_ context.Context, results []*RetrievalResult) []*RetrievalResult {
	if len(results) == 0 {
		return results
	}

	itemIDs := make(map[string]bool)
	for _, result := range results {
		itemIDs[result.Item.ID] = true
	}

	itemChunksMap := make(map[string][]*KnowledgeChunk)
	for itemID := range itemIDs {
		chunks, err := r.loadAllChunksForItem(itemID)
		if err != nil {
			r.logger.Warn("Failed to load document chunks", zap.String("itemId", itemID), zap.Error(err))
			continue
		}
		itemChunksMap[itemID] = chunks
	}

	// Items keep the order of their best result: results arrive sorted by
	// score, and ranging over the map would shuffle documents.
	resultsByItem := make(map[string][]*RetrievalResult)
	itemOrder := make([]string, 0, len(itemIDs))
	for _, result := range results {
		itemID := result.Item.ID
		if _, seen := resultsByItem[itemID]; !seen {
			itemOrder = append(itemOrder, itemID)
		}
		resultsByItem[itemID] = append(resultsByItem[itemID], result)
	}

	expandedResults := make([]*RetrievalResult, 0, len(results))
	processedChunkIDs := make(map[string]bool)

	for _, itemID := range itemOrder {
		itemResults := resultsByItem[itemID]

		allChunks, exists := itemChunksMap[itemID]
		if !exists {

			for _, result := range itemResults {
				if !processedChunkIDs[result.Chunk.ID] {
					expandedResults = append(expandedResults, result)
					processedChunkIDs[result.Chunk.ID] = true
				}
			}
			continue
		}

		for _, result := range itemResults {
			if !processedChunkIDs[result.Chunk.ID] {
				expandedResults = append(expandedResults, result)
				processedChunkIDs[result.Chunk.ID] = true
			}
		}

		sortedItemResults := make([]*RetrievalResult, len(itemResults))
		copy(sortedItemResults, itemResults)
		sort.Slice(sortedItemResults, func(i, j int) bool {
			return sortedItemResults[i].Score > sortedItemResults[j].Score
		})

		maxExpandFrom := 3
		if len(sortedItemResults) < maxExpandFrom {
			maxExpandFrom = len(sortedItemResults)
		}

		relatedChunksMap := make(map[string]*KnowledgeChunk)

		for i := 0; i < maxExpandFrom; i++ {
			result := sortedItemResults[i]

			relatedChunks := r.findRelatedChunks(result.Chunk, allChunks, processedChunkIDs)
			for _, relatedChunk := range relatedChunks {

				if !processedChunkIDs[relatedChunk.ID] {
					relatedChunksMap[relatedChunk.ID] = relatedChunk
				}
			}
		}

		maxExpandPerItem := 8

		relatedChunksList := make([]*KnowledgeChunk, 0, len(relatedChunksMap))
		for _, chunk := range relatedChunksMap {
			relatedChunksList = append(relatedChunksList, chunk)
		}

		sort.Slice(relatedChunksList, func(i, j int) bool {

			minDistI := len(allChunks)
			minDistJ := len(allChunks)
			for _, result := range itemResults {
				distI := abs(relatedChunksList[i].ChunkIndex - result.Chunk.ChunkIndex)
				distJ := abs(relatedChunksList[j].ChunkIndex - result.Chunk.ChunkIndex)
				if distI < minDistI {
					minDistI = distI
				}
				if distJ < minDistJ {
					minDistJ = distJ
				}
			}
			return minDistI < minDistJ
		})

		if len(relatedChunksList) > maxExpandPerItem {
			relatedChunksList = relatedChunksList[:maxExpandPerItem]
		}

		maxScore := 0.0
		maxSimilarity := 0.0
		for _, result := range itemResults {
			if result.Score > maxScore {
				maxScore = result.Score
			}
			if result.Similarity > maxSimilarity {
				maxSimilarity = result.Similarity
			}
		}

		hybridWeight := r.config.HybridWeight
		expandedSimilarity := maxSimilarity * 0.8

		expandedBM25 := 0.0
		expandedScore := hybridWeight*expandedSimilarity + (1-hybridWeight)*expandedBM25

		for _, relatedChunk := range relatedChunksList {
			expandedResult := &RetrievalResult{
				Chunk:      relatedChunk,
				Item:       itemResults[0].Item,
				Similarity: expandedSimilarity,
				Score:      expandedScore,
			}
			expandedResults = append(expandedResults, expandedResult)
			processedChunkIDs[relatedChunk.ID] = true
		}
	}

	return expandedResults
}

func (r *Retriever) loadAllChunksForItem(itemID string) ([]*KnowledgeChunk, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rows, err := r.pg.LoadChunksForItem(ctx, itemID)
	if err != nil {
		return nil, fmt.Errorf("failed to query chunks: %w", err)
	}
	out := make([]*KnowledgeChunk, 0, len(rows))
	for _, c := range rows {
		out = append(out, &KnowledgeChunk{
			ID:         c.ID,
			ItemID:     c.ItemID,
			ChunkIndex: c.ChunkIndex,
			ChunkText:  c.ChunkText,
			Embedding:  c.Embedding,
		})
	}
	return out, nil
}

func (r *Retriever) findRelatedChunks(targetChunk *KnowledgeChunk, allChunks []*KnowledgeChunk, processedChunkIDs map[string]bool) []*KnowledgeChunk {
	related := make([]*KnowledgeChunk, 0)

	for _, chunk := range allChunks {
		if chunk.ID == targetChunk.ID {
			continue
		}

		if processedChunkIDs[chunk.ID] {
			continue
		}

		indexDiff := chunk.ChunkIndex - targetChunk.ChunkIndex
		if indexDiff >= -2 && indexDiff <= 2 && indexDiff != 0 {
			related = append(related, chunk)
		}
	}

	sort.Slice(related, func(i, j int) bool {
		diffI := abs(related[i].ChunkIndex - targetChunk.ChunkIndex)
		diffJ := abs(related[j].ChunkIndex - targetChunk.ChunkIndex)
		return diffI < diffJ
	})

	if len(related) > 4 {
		related = related[:4]
	}

	return related
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}
