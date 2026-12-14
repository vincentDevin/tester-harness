package builtin

import (
	"context"
	"strings"
	"testing"

	"tester-harness/internal/mcp"

	"go.uber.org/zap"
)

// TestOpsecProfileHandler exercises the registered opsec_profile tool (no database):
// the default full profile, and an unknown category returning a helpful message
// rather than an error result.
func TestOpsecProfileHandler(t *testing.T) {
	t.Parallel()
	srv := mcp.NewServer(zap.NewNop())
	registerOpsecProfileTool(srv, zap.NewNop())

	res, _, err := srv.CallTool(context.Background(), "opsec_profile", nil)
	if err != nil {
		t.Fatalf("CallTool opsec_profile: %v", err)
	}
	if res.IsError {
		t.Fatalf("opsec_profile returned IsError: %s", res.Content[0].Text)
	}
	text := res.Content[0].Text
	for _, want := range []string{"Active opsec posture", "Harness OPSEC self-profile"} {
		if !strings.Contains(text, want) {
			t.Errorf("opsec_profile output missing %q", want)
		}
	}
	assertHasJSONBlock(t, text)

	res2, _, err := srv.CallTool(context.Background(), "opsec_profile",
		map[string]interface{}{"category": "definitely-not-a-category"})
	if err != nil {
		t.Fatalf("opsec_profile bogus category: %v", err)
	}
	if res2.IsError {
		t.Fatalf("opsec_profile bogus category IsError: %s", res2.Content[0].Text)
	}
	if !strings.Contains(res2.Content[0].Text, "No signals in category") {
		t.Errorf("bogus category: got %q, want a 'No signals in category' message", res2.Content[0].Text)
	}
}

func TestAsString(t *testing.T) {
	t.Parallel()
	if got := asString("hi"); got != "hi" {
		t.Errorf("asString(string) = %q, want hi", got)
	}
	if got := asString(42); got != "" {
		t.Errorf("asString(int) = %q, want empty", got)
	}
	if got := asString(nil); got != "" {
		t.Errorf("asString(nil) = %q, want empty", got)
	}
}
