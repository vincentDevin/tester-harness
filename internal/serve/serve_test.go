package serve

import (
	"strings"
	"testing"

	"tester-harness/internal/redact"
	"tester-harness/internal/toolapi"
)

func TestExecOutputSnippet(t *testing.T) {
	r := redact.New(nil) // default patterns only; no per-tool config needed

	t.Run("masks secrets in result text", func(t *testing.T) {
		exec := &toolapi.ToolExecution{
			Result: &toolapi.ToolResult{Content: []toolapi.Content{
				{Type: "text", Text: "found creds AKIAIOSFODNN7EXAMPLE in the bucket"},
			}},
		}
		got := execOutputSnippet(exec, r)
		if strings.Contains(got, "AKIAIOSFODNN7EXAMPLE") {
			t.Fatalf("raw AWS key leaked onto the feed: %q", got)
		}
		if !strings.Contains(got, "[REDACTED_AWS_KEY]") {
			t.Fatalf("expected the key to be masked, got %q", got)
		}
	})

	t.Run("falls back to the error string", func(t *testing.T) {
		exec := &toolapi.ToolExecution{Error: "connection refused"}
		if got := execOutputSnippet(exec, r); got != "connection refused" {
			t.Fatalf("error fallback = %q, want %q", got, "connection refused")
		}
	})

	t.Run("empty execution yields empty snippet", func(t *testing.T) {
		if got := execOutputSnippet(&toolapi.ToolExecution{}, r); got != "" {
			t.Fatalf("empty exec should produce no snippet, got %q", got)
		}
		if got := execOutputSnippet(nil, r); got != "" {
			t.Fatalf("nil exec should produce no snippet, got %q", got)
		}
	})

	t.Run("truncates long multibyte output on a rune boundary", func(t *testing.T) {
		// 5000 three-byte runes, well over the 4000-rune cap.
		long := strings.Repeat("あ", 5000)
		exec := &toolapi.ToolExecution{
			Result: &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: long}}},
		}
		got := execOutputSnippet(exec, r)
		if !strings.HasSuffix(got, "… (truncated)") {
			t.Fatalf("expected truncation marker, got suffix %q", got[len(got)-30:])
		}
		if !strings.Contains(got, "あ") {
			t.Fatalf("truncated output lost its content")
		}
		// The prefix before the marker must be valid UTF-8 (no split rune).
		prefix := strings.TrimSuffix(got, "\n… (truncated)")
		if strings.ContainsRune(prefix, '�') {
			t.Fatalf("truncation split a multibyte rune")
		}
	})

	t.Run("nil redactor passes through unmasked", func(t *testing.T) {
		exec := &toolapi.ToolExecution{
			Result: &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: "plain output"}}},
		}
		if got := execOutputSnippet(exec, nil); got != "plain output" {
			t.Fatalf("nil redactor = %q, want %q", got, "plain output")
		}
	})
}
