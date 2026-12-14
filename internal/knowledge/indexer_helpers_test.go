package knowledge

import (
	"testing"

	"go.uber.org/zap"
)

func TestEstimateTokens(t *testing.T) {
	t.Parallel()
	idx := NewIndexer(nil, nil, zap.NewNop())
	if got := idx.estimateTokens(""); got != 0 {
		t.Errorf("estimateTokens(\"\") = %d, want 0", got)
	}
	if got := idx.estimateTokens("abcdefgh"); got != 2 { // 8 runes / 4
		t.Errorf("estimateTokens(8 chars) = %d, want 2", got)
	}
}

func TestExtractLastTokens(t *testing.T) {
	t.Parallel()
	idx := NewIndexer(nil, nil, zap.NewNop())
	if got := idx.extractLastTokens("", 5); got != "" {
		t.Errorf("extractLastTokens(empty text) = %q, want empty", got)
	}
	if got := idx.extractLastTokens("anything", 0); got != "" {
		t.Errorf("extractLastTokens(tokenCount=0) = %q, want empty", got)
	}
	// Short text (<= tokenCount*4 chars) is returned unchanged.
	if got := idx.extractLastTokens("short", 10); got != "short" {
		t.Errorf("extractLastTokens(short) = %q, want short", got)
	}
}
