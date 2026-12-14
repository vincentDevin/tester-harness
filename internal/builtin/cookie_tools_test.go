package builtin

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"go.uber.org/zap"

	"tester-harness/internal/cookiescope"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
)

func cookieBoundCtx(t *testing.T, rawScope string) context.Context {
	t.Helper()
	ctx, err := sandbox.BindEngagement(context.Background(), 7, "", "app.example.com", []byte(rawScope), sandbox.EngagementState{})
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}

func TestAnalyzeCookiesTool(t *testing.T) {
	srv := mcp.NewServer(zap.NewNop())
	registerCookieAnalysisTool(srv, zap.NewNop())
	registerCookieAnalysisTool(nil, nil)

	if text, isErr := covACall(t, srv, context.Background(), mcp.ToolAnalyzeCookies, map[string]any{
		"host": "app.example.com", "set_cookie": "sid=1; Domain=example.com",
	}); !isErr || !strings.Contains(text, "No active engagement") {
		t.Errorf("unbound = %v %q", isErr, text)
	}
	bound := cookieBoundCtx(t, `{"hostnames":[".example.com"]}`)
	if text, isErr := covACall(t, srv, bound, mcp.ToolAnalyzeCookies, map[string]any{"set_cookie": "sid=1"}); !isErr || !strings.Contains(text, "host is required") {
		t.Errorf("missing host = %v %q", isErr, text)
	}
	if text, isErr := covACall(t, srv, bound, mcp.ToolAnalyzeCookies, map[string]any{"host": "app.example.com"}); !isErr || !strings.Contains(text, "set_cookie must be") {
		t.Errorf("missing set_cookie = %v %q", isErr, text)
	}
	text, isErr := covACall(t, srv, bound, mcp.ToolAnalyzeCookies, map[string]any{
		"host": "app.example.com",
		"set_cookie": []any{
			"sid=secret-cookie-value; Domain=example.com",
			"other=secret-cookie-value; Domain=co.uk",
		},
	})
	if isErr || strings.Contains(text, "secret-cookie-value") {
		t.Fatalf("call = %v %q", isErr, text)
	}
	var out cookiescope.Analysis
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatal(err)
	}
	if out.Checked != 2 || out.Flagged != 1 || out.Findings[0].Rule != cookiescope.RulePublicSuffixDomain ||
		strings.Join(out.InScopeDomains, ",") != "example.com" {
		t.Errorf("analysis = %+v", out)
	}
	// A single string is accepted too.
	text, isErr = covACall(t, srv, bound, mcp.ToolAnalyzeCookies, map[string]any{
		"host": "app.example.com", "set_cookie": "sid=1; Domain=other.example.com",
	})
	if isErr || !strings.Contains(text, cookiescope.RuleDomainMismatch) {
		t.Errorf("single string = %v %q", isErr, text)
	}
}

func TestCookieHeaderArgsValidation(t *testing.T) {
	if got, err := cookieHeaderArgs([]string{" a=1 ", " ", "b=2"}); err != nil || len(got) != 2 || got[1] != "b=2" {
		t.Errorf("[]string = %v, %v", got, err)
	}
	for name, raw := range map[string]any{
		"nil":       nil,
		"number":    7,
		"bad item":  []any{1},
		"empty":     []string{" "},
		"too large": strings.Repeat("x", 16<<10+1),
		"too many": func() []string {
			out := make([]string, maxCookieHeaders+1)
			for i := range out {
				out[i] = "a=b"
			}
			return out
		}(),
	} {
		if _, err := cookieHeaderArgs(raw); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
