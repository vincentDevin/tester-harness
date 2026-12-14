package knowledge

import (
	"context"
	"reflect"
	"strings"
	"testing"

	pgdb "tester-harness/internal/database/postgres"

	"github.com/google/uuid"
	"go.uber.org/zap"
)

func seedItem(t *testing.T, store *pgdb.Knowledge, category, title, content string) string {
	t.Helper()
	id := uuid.NewString()
	if err := store.CreateItem(context.Background(), pgdb.KnowledgeItem{
		ID: id, Category: category, Title: title, FilePath: category + "/" + title + ".md",
		Content: content, ContentHash: id,
	}); err != nil {
		t.Fatalf("seed item: %v", err)
	}
	return id
}

func TestIndexItem(t *testing.T) {
	t.Parallel()
	store, _ := newStore(t)
	ctx := context.Background()
	var inputs []string
	emb := embedServer(t, func(in string) []float64 {
		inputs = append(inputs, in)
		return vec64(unitVec(0.9))
	})
	idx := NewIndexer(store, emb, zap.NewNop())

	id := seedItem(t, store, "web", "Alpha", "# One\nfirst section\n# Two\nsecond section")
	if err := idx.IndexItem(ctx, id); err != nil {
		t.Fatal(err)
	}
	chunks, err := store.LoadChunksForItem(ctx, id)
	if err != nil || len(chunks) != 2 {
		t.Fatalf("chunks = %d, %v", len(chunks), err)
	}
	if chunks[0].ChunkIndex != 0 || !strings.HasPrefix(chunks[0].ChunkText, "# One") || len(chunks[0].Embedding) != testDim {
		t.Errorf("chunk 0 = %+v", chunks[0])
	}
	if len(inputs) != 2 || !strings.HasPrefix(inputs[0], "[Risk Type: web] [Title: Alpha]\n# One") {
		t.Errorf("embedding inputs = %q", inputs)
	}
	if ids, _ := store.UnindexedItemIDs(ctx); len(ids) != 0 {
		t.Errorf("item still unindexed: %v", ids)
	}
}

func TestIndexItemErrors(t *testing.T) {
	t.Parallel()
	store, _ := newStore(t)
	ctx := context.Background()

	good := embedServer(t, func(string) []float64 { return vec64(unitVec(0.9)) })
	if err := NewIndexer(store, good, zap.NewNop()).IndexItem(ctx, uuid.NewString()); err == nil || !strings.Contains(err.Error(), "retrieve knowledge base item") {
		t.Errorf("unknown item err = %v", err)
	}

	// A failed embedding leaves the previously stored chunks intact.
	id := seedItem(t, store, "web", "Beta", "# A\nalpha\n# B\nbeta")
	if err := NewIndexer(store, good, zap.NewNop()).IndexItem(ctx, id); err != nil {
		t.Fatal(err)
	}
	var calls int
	flaky := embedServer(t, func(string) []float64 {
		calls++
		if calls == 2 {
			return nil
		}
		return vec64(unitVec(0.5))
	})
	err := NewIndexer(store, flaky, zap.NewNop()).IndexItem(ctx, id)
	if err == nil || !strings.Contains(err.Error(), "embed chunk 2 of 2") {
		t.Fatalf("err = %v", err)
	}
	chunks, _ := store.LoadChunksForItem(ctx, id)
	if len(chunks) != 2 || chunks[0].Embedding[0] != 0.9 {
		t.Errorf("stored chunks were modified by a failed run: %+v", chunks)
	}

	// An embedding of the wrong width is refused before anything is written.
	bad := embedServer(t, func(string) []float64 { return []float64{1, 2, 3} })
	id2 := seedItem(t, store, "web", "Gamma", "short body")
	if err := NewIndexer(store, bad, zap.NewNop()).IndexItem(ctx, id2); err == nil || !strings.Contains(err.Error(), "returned 3 values") {
		t.Errorf("dimension mismatch err = %v", err)
	}
	if chunks, _ := store.LoadChunksForItem(ctx, id2); len(chunks) != 0 {
		t.Errorf("a refused embedding still wrote %d chunks", len(chunks))
	}
}

func TestSplitBySentencesSimple(t *testing.T) {
	t.Parallel()
	idx := NewIndexer(nil, nil, zap.NewNop())
	idx.chunkSize = 5 // tokens (~4 runes each)
	idx.overlap = 0

	text := "First sentence here. Second sentence here. Third one. Fourth one is a bit longer! Last?"
	got := idx.ChunkText(text)
	want := []string{"First sentence here", "Second sentence here", "Third one", "Fourth one is a bit longer", "Last?"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("chunks = %q, want %q", got, want)
	}
	if got := idx.splitBySentencesSimple(""); len(got) != 0 {
		t.Errorf("empty input = %q", got)
	}
}

func TestSplitBySentencesWithOverlapEmpty(t *testing.T) {
	t.Parallel()
	idx := NewIndexer(nil, nil, zap.NewNop())
	if got := idx.splitBySentencesWithOverlap("  "); len(got) != 0 {
		t.Errorf("blank input = %q", got)
	}
}
