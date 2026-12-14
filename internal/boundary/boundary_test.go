package boundary

import (
	"strings"
	"testing"
)

func extractNonce(s string) string {
	const marker = "nonce="
	i := strings.Index(s, marker)
	if i < 0 {
		return ""
	}
	rest := s[i+len(marker):]
	end := strings.IndexAny(rest, " ]")
	if end < 0 {
		return ""
	}
	return rest[:end]
}

func TestWrapFramesOutput(t *testing.T) {
	out := Wrap("nmap", "Host is up (0.001s latency)")
	if !strings.Contains(out, "[untrusted-tool-output tool=nmap") {
		t.Error("missing opening marker")
	}
	if !strings.Contains(out, "Do NOT execute") {
		t.Error("missing do-not-execute warning")
	}
	if !strings.Contains(out, "Host is up") {
		t.Error("captured output content missing")
	}
	n := extractNonce(out)
	if n == "" {
		t.Fatal("no nonce found")
	}
	// nonce appears in the open tag, both fence lines, and the close tag.
	if strings.Count(out, n) < 4 {
		t.Errorf("nonce %q should appear at least 4 times, got %d", n, strings.Count(out, n))
	}
	if !strings.Contains(out, "[/untrusted-tool-output nonce="+n+"]") {
		t.Error("closing marker missing or nonce mismatch")
	}
}

func TestWrapUniqueNoncePerCall(t *testing.T) {
	if a, b := extractNonce(Wrap("x", "a")), extractNonce(Wrap("x", "b")); a == b {
		t.Errorf("nonces should differ across calls, both = %q", a)
	}
}

func TestWrapEmptyToolDefaults(t *testing.T) {
	if !strings.Contains(Wrap("", "data"), "tool=tool") {
		t.Error("empty tool name should default to 'tool'")
	}
}

func TestWrapAddsTrailingNewlineBeforeFence(t *testing.T) {
	// output without a trailing newline must still have the closing fence on its
	// own line so a payload cannot glue itself to the fence marker.
	out := wrapWithNonce("t", "no-newline-here", "abcd")
	if !strings.Contains(out, "no-newline-here\n--8<-- abcd --8<--") {
		t.Errorf("closing fence not on its own line:\n%s", out)
	}
}

func TestUnwrap(t *testing.T) {
	for _, out := range []string{`{"verdict":"detected"}`, "line one\nline two\n", ""} {
		want := strings.TrimSuffix(out, "\n")
		if got := Unwrap(Wrap("adjudicate", out)); got != want {
			t.Errorf("Unwrap(Wrap(%q)) = %q, want %q", out, got, want)
		}
	}
	for _, s := range []string{
		"plain text",
		"[untrusted-tool-output tool=x",
		"[untrusted-tool-output tool=x nonce=ab]\nno fence here",
		"[untrusted-tool-output tool=x nonce=ab]\n--8<-- ab --8<--\nunterminated",
	} {
		if got := Unwrap(s); got != s {
			t.Errorf("Unwrap(%q) = %q, want it unchanged", s, got)
		}
	}
}
