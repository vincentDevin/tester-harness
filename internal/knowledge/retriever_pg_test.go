package knowledge

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	pgdb "tester-harness/internal/database/postgres"

	"github.com/google/uuid"
	"go.uber.org/zap"
)

// seedChunks stores one item whose chunk i has the given similarity to e0.
func seedChunks(t *testing.T, store *pgdb.Knowledge, category, title string, sims []float64) []string {
	t.Helper()
	id := seedItem(t, store, category, title, "content")
	inserts := make([]pgdb.ChunkInsert, len(sims))
	ids := make([]string, len(sims))
	for i, s := range sims {
		ids[i] = uuid.NewString()
		inserts[i] = pgdb.ChunkInsert{ID: ids[i], ChunkIndex: i, ChunkText: "chunk body " + title + " " + string(rune('a'+i)), Embedding: unitVec(s)}
	}
	if err := store.ReplaceChunks(context.Background(), id, inserts); err != nil {
		t.Fatalf("seed chunks: %v", err)
	}
	_ = id
	return ids
}

// queryEmbedder maps the (prefixed) query to a similarity against e0.
func queryEmbedder(t *testing.T, seen *[]string) *Embedder {
	var mu sync.Mutex
	return embedServer(t, func(in string) []float64 {
		mu.Lock()
		*seen = append(*seen, in)
		mu.Unlock()
		return vec64(unitVec(1))
	})
}

func TestSearchExpandsNeighbouringChunks(t *testing.T) {
	t.Parallel()
	store, _ := newStore(t)
	// Chunk 3 matches; the rest are too dissimilar to be hits themselves.
	ids := seedChunks(t, store, "web", "Guide", []float64{0.05, 0.05, 0.05, 0.99, 0.05, 0.05, 0.05, 0.05})
	// A second item that only matches weakly stays unexpanded alongside.
	seedChunks(t, store, "net", "Other", []float64{0.97})

	var seen []string
	r := NewRetriever(store, queryEmbedder(t, &seen), &RetrievalConfig{TopK: 5, SimilarityThreshold: 0.9, HybridWeight: 0.7, CandidatePoolSize: 100}, zap.NewNop())

	res, err := r.Search(context.Background(), &SearchRequest{Query: "guide"})
	if err != nil {
		t.Fatal(err)
	}
	byChunk := map[string]*RetrievalResult{}
	for _, x := range res {
		byChunk[x.Chunk.ID] = x
	}
	// Direct hit, plus the four chunks within two positions of it; chunks further away stay out.
	for _, i := range []int{1, 2, 3, 4, 5} {
		if byChunk[ids[i]] == nil {
			t.Errorf("chunk %d missing from results", i)
		}
	}
	for _, i := range []int{0, 6, 7} {
		if byChunk[ids[i]] != nil {
			t.Errorf("chunk %d should not be pulled in", i)
		}
	}
	direct, neighbour := byChunk[ids[3]], byChunk[ids[2]]
	if direct == nil || neighbour == nil {
		t.Fatal("missing direct or neighbour result")
	}
	if neighbour.Similarity >= direct.Similarity || neighbour.Similarity <= 0 {
		t.Errorf("neighbour similarity %v should be a discounted share of %v", neighbour.Similarity, direct.Similarity)
	}
	if neighbour.Item.Title != "Guide" || len(res) != 6 {
		t.Errorf("results = %d, neighbour item %+v", len(res), neighbour.Item)
	}
}

func TestSearchRiskTypeTopKAndDefaults(t *testing.T) {
	t.Parallel()
	store, _ := newStore(t)
	for i := range 4 {
		seedChunks(t, store, "web", "Doc"+string(rune('A'+i)), []float64{0.95 - float64(i)*0.01})
	}
	seedChunks(t, store, "net", "Net", []float64{0.99})

	var seen []string
	// Zero-valued config: TopK 5 and threshold 0.7 apply; hybrid weight 0 is valid.
	r := NewRetriever(store, queryEmbedder(t, &seen), &RetrievalConfig{}, zap.NewNop())

	res, err := r.Search(context.Background(), &SearchRequest{Query: "zz", RiskType: "web", TopK: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(seen) != 1 || seen[0] != "[Risk Type: web] zz" {
		t.Errorf("embedded query = %q", seen)
	}
	if len(res) != 2 {
		t.Fatalf("TopK 2 returned %d results", len(res))
	}
	for _, x := range res {
		if x.Item.Category != "web" {
			t.Errorf("risk type filter leaked %q", x.Item.Category)
		}
	}
	if res[0].Score < res[1].Score {
		t.Error("results are not ordered by score")
	}

	res, err = r.Search(context.Background(), &SearchRequest{Query: "zz"})
	if err != nil || len(res) != 5 {
		t.Errorf("default TopK = %d results, %v; want 5", len(res), err)
	}
}

func TestSearchBlendsKeywordScore(t *testing.T) {
	t.Parallel()
	store, _ := newStore(t)
	// Equal similarity; only the second chunk's text contains the query term.
	id := seedItem(t, store, "web", "Plain", "x")
	if err := store.ReplaceChunks(context.Background(), id, []pgdb.ChunkInsert{
		{ID: uuid.NewString(), ChunkIndex: 0, ChunkText: "unrelated filler words", Embedding: unitVec(0.9)},
	}); err != nil {
		t.Fatal(err)
	}
	id2 := seedItem(t, store, "web", "Plain2", "x")
	if err := store.ReplaceChunks(context.Background(), id2, []pgdb.ChunkInsert{
		{ID: uuid.NewString(), ChunkIndex: 0, ChunkText: "kerberoasting walkthrough", Embedding: unitVec(0.9)},
	}); err != nil {
		t.Fatal(err)
	}

	var seen []string
	// An out-of-range weight falls back to 0.7.
	r := NewRetriever(store, queryEmbedder(t, &seen), &RetrievalConfig{TopK: 5, SimilarityThreshold: 0.8, HybridWeight: 7}, zap.NewNop())
	res, err := r.Search(context.Background(), &SearchRequest{Query: "kerberoasting"})
	if err != nil || len(res) != 2 {
		t.Fatalf("results = %d, %v", len(res), err)
	}
	if !strings.Contains(res[0].Chunk.ChunkText, "kerberoasting") || res[0].Score <= res[1].Score {
		t.Errorf("keyword match should rank first: %+v / %+v", res[0], res[1])
	}
}

func TestSearchErrors(t *testing.T) {
	t.Parallel()
	store, pool := newStore(t)
	cfg := &RetrievalConfig{TopK: 5, SimilarityThreshold: 0.7, HybridWeight: 0.7}

	failing := embedServer(t, func(string) []float64 { return nil })
	if _, err := NewRetriever(store, failing, cfg, zap.NewNop()).Search(context.Background(), &SearchRequest{Query: "q"}); err == nil || !strings.Contains(err.Error(), "vectorize query") {
		t.Errorf("embedder failure err = %v", err)
	}

	var seen []string
	r := NewRetriever(store, queryEmbedder(t, &seen), cfg, zap.NewNop())
	pool.Close()
	if _, err := r.Search(context.Background(), &SearchRequest{Query: "q"}); err == nil || !strings.Contains(err.Error(), "query vectors") {
		t.Errorf("store failure err = %v", err)
	}
}

func TestExpandContextWithoutStoredChunks(t *testing.T) {
	t.Parallel()
	store, pool := newStore(t)
	var seen []string
	r := NewRetriever(store, queryEmbedder(t, &seen), &RetrievalConfig{HybridWeight: 0.7}, zap.NewNop())

	if got := r.expandContext(context.Background(), nil); len(got) != 0 {
		t.Errorf("empty input = %v", got)
	}

	// When an item's chunks cannot be loaded the direct hits are returned
	// unchanged and de-duplicated by chunk.
	pool.Close()
	item := &KnowledgeItem{ID: "i1"}
	in := []*RetrievalResult{
		{Chunk: &KnowledgeChunk{ID: "c1", ChunkIndex: 0}, Item: item, Score: 0.9},
		{Chunk: &KnowledgeChunk{ID: "c1", ChunkIndex: 0}, Item: item, Score: 0.8},
		{Chunk: &KnowledgeChunk{ID: "c2", ChunkIndex: 1}, Item: item, Score: 0.7},
	}
	got := r.expandContext(context.Background(), in)
	if len(got) != 2 {
		t.Errorf("got %d results, want 2 unique chunks", len(got))
	}
}

func TestAbs(t *testing.T) {
	t.Parallel()
	if abs(-3) != 3 || abs(4) != 4 || abs(0) != 0 {
		t.Error("abs")
	}
}

// TestSearchCarriesFetchedProvenance: a retrieved fetched page keeps its source
// URL and source on the result item, so the tool can frame it as untrusted.
func TestSearchCarriesFetchedProvenance(t *testing.T) {
	t.Parallel()
	store, _ := newStore(t)
	id := uuid.NewString()
	if err := store.CreateItem(context.Background(), pgdb.KnowledgeItem{
		ID: id, Category: "Fetched", Title: "Advisory", Content: "advisory body",
		ContentHash: "h", Source: "doc-a", SourceURL: "https://example.test/advisory",
		FetchedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.ReplaceChunks(context.Background(), id, []pgdb.ChunkInsert{
		{ID: uuid.NewString(), ChunkIndex: 0, ChunkText: "advisory chunk", Embedding: unitVec(0.99)},
	}); err != nil {
		t.Fatal(err)
	}

	var seen []string
	r := NewRetriever(store, queryEmbedder(t, &seen), &RetrievalConfig{TopK: 5, SimilarityThreshold: 0.7, HybridWeight: 0.7}, zap.NewNop())
	res, err := r.Search(context.Background(), &SearchRequest{Query: "advisory"})
	if err != nil || len(res) == 0 {
		t.Fatalf("Search = %+v, %v", res, err)
	}
	if res[0].Item.SourceURL != "https://example.test/advisory" || res[0].Item.Source != "doc-a" {
		t.Errorf("result item = %+v, want the fetched provenance", res[0].Item)
	}
}
