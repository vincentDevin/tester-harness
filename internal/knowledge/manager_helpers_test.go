package knowledge

import (
	"testing"
)

func TestContentHash(t *testing.T) {
	t.Parallel()
	if contentHash(nil) != "" || contentHash([]byte("")) != "" {
		t.Error("contentHash(empty) should be an empty string")
	}
	h := contentHash([]byte("hello"))
	if len(h) != 64 {
		t.Errorf("contentHash length = %d, want 64 hex chars", len(h))
	}
	if h != contentHash([]byte("hello")) {
		t.Error("contentHash should be deterministic")
	}
	if h == contentHash([]byte("world")) {
		t.Error("contentHash should differ for different content")
	}
}
