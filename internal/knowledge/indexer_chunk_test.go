package knowledge

import (
	"slices"
	"strings"
	"testing"
)

// TestChunkText characterizes the overlap chunker's cascade: markdown-header
// split first, oversized sections re-split by paragraph, oversized
// paragraphs re-split by sentence with overlap. ChunkText
// touches none of the Indexer's pg/embedder/logger fields, so
// NewIndexer(nil, nil, nil) (chunkSize 512 tokens, overlap 50, 1 token ~ 4
// runes) is safe.
func TestChunkText(t *testing.T) {
	idx := NewIndexer(nil, nil, nil)

	t.Run("short plain text is one chunk", func(t *testing.T) {
		got := idx.ChunkText("just a short note about nmap")
		if len(got) != 1 || got[0] != "just a short note about nmap" {
			t.Errorf("chunks = %q, want the input as a single chunk", got)
		}
	})

	t.Run("markdown headers split sections, preamble kept", func(t *testing.T) {
		text := "preamble line\n# Section A\nbody a\n## Section B\nbody b"
		got := idx.ChunkText(text)
		if len(got) != 3 {
			t.Fatalf("chunks = %d (%q), want 3 (preamble + 2 sections)", len(got), got)
		}
		if got[0] != "preamble line" {
			t.Errorf("chunk[0] = %q, want the preamble", got[0])
		}
		if !strings.HasPrefix(got[1], "# Section A") || !strings.Contains(got[1], "body a") {
			t.Errorf("chunk[1] = %q, want section A with its header", got[1])
		}
		if !strings.HasPrefix(got[2], "## Section B") {
			t.Errorf("chunk[2] = %q, want section B with its header", got[2])
		}
	})

	t.Run("oversized section splits on blank-line paragraphs", func(t *testing.T) {
		// Two paragraphs ~300 tokens each: the joined section exceeds the
		// 512-token chunkSize, each paragraph alone fits.
		para1 := strings.TrimSpace(strings.Repeat("alpha beta gamma delta ", 55))
		para2 := strings.TrimSpace(strings.Repeat("epsilon zeta eta theta ", 55))
		got := idx.ChunkText(para1 + "\n\n" + para2)
		if len(got) != 2 {
			t.Fatalf("chunks = %d, want 2 (one per paragraph)", len(got))
		}
		if got[0] != para1 || got[1] != para2 {
			t.Errorf("paragraph chunks do not match the inputs")
		}
	})

	t.Run("oversized paragraph splits by sentence with overlap", func(t *testing.T) {
		// One blank-line-free paragraph far over chunkSize, built from
		// distinct sentences.
		var b strings.Builder
		for range 80 {
			b.WriteString("sentence")
			b.WriteString(strings.Repeat(" filler", 10))
			b.WriteString(". ")
		}
		got := idx.ChunkText(strings.TrimSpace(b.String()))
		if len(got) < 2 {
			t.Fatalf("chunks = %d, want several (sentence split must engage)", len(got))
		}
		for i, c := range got {
			if strings.TrimSpace(c) == "" {
				t.Errorf("chunk[%d] is empty", i)
			}
			if tokens := idx.estimateTokens(c); tokens > idx.chunkSize+idx.overlap {
				t.Errorf("chunk[%d] = %d est. tokens, want <= chunkSize+overlap (%d)", i, tokens, idx.chunkSize+idx.overlap)
			}
		}
	})

	t.Run("empty input yields one empty chunk (pinned as-is)", func(t *testing.T) {
		got := idx.ChunkText("")
		if len(got) != 1 || got[0] != "" {
			t.Errorf("chunks = %q, want the historical single-empty-chunk shape", got)
		}
	})
}

// TestPackageChunkTextMatchesIndexer pins the exported chunker to the indexer's
// defaults, so the feed path chunks fetched text exactly as embedding does.
func TestPackageChunkTextMatchesIndexer(t *testing.T) {
	idx := NewIndexer(nil, nil, nil)
	for _, text := range []string{
		"",
		"just a short note about nmap",
		"preamble line\n# Section A\nbody a\n## Section B\nbody b",
		strings.Repeat("alpha beta gamma delta. ", 400),
	} {
		if got, want := ChunkText(text), idx.ChunkText(text); !slices.Equal(got, want) {
			t.Errorf("ChunkText(%q) = %q, want the indexer's %q", text, got, want)
		}
	}
}
