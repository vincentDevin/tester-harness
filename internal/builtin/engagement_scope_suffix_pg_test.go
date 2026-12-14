package builtin

import (
	"context"
	"strings"
	"testing"

	"go.uber.org/zap"

	"tester-harness/internal/execgate"
	"tester-harness/internal/mcp"
)

func TestStartEngagementRejectsPublicSuffixWildcard(t *testing.T) {
	t.Parallel()
	pool := covAPool(t)
	srv := mcp.NewServer(zap.NewNop())
	registerEngagementTools(srv, nil, pool, nil, nil, nil, false, false, execgate.OperatorApproval{}, nil, zap.NewNop())
	ctx := context.Background()
	text, isErr := covACall(t, srv, ctx, mcp.ToolStartEngagement, map[string]any{
		"name": "suffix-bad", "target": "app.example.com",
		"scope": map[string]any{"hostnames": []any{".co.uk"}},
	})
	if !isErr || !strings.Contains(text, "public suffix") {
		t.Errorf("public suffix scope = %v %q", isErr, text)
	}
	text, isErr = covACall(t, srv, ctx, mcp.ToolStartEngagement, map[string]any{
		"name": "suffix-url-glob", "target": "app.example.com",
		"scope": map[string]any{"url_globs": []any{"https://*.github.io/*"}},
	})
	if !isErr || !strings.Contains(text, "public suffix") {
		t.Errorf("public suffix URL glob = %v %q", isErr, text)
	}
	text, isErr = covACall(t, srv, ctx, mcp.ToolStartEngagement, map[string]any{
		"name": "suffix-ok", "target": "app.example.com",
		"scope": map[string]any{"hostnames": []any{".example.com"}},
	})
	if isErr {
		t.Errorf("valid suffix scope = %q", text)
	}
}
