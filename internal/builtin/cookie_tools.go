package builtin

import (
	"context"
	"fmt"
	"strings"

	"go.uber.org/zap"

	"tester-harness/internal/cookiescope"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"
)

const maxCookieHeaders = 200

// registerCookieAnalysisTool registers the local Set-Cookie scope analyzer:
// no network call, checked against the public suffix list and the bound
// engagement's scope, never echoing cookie values.
func registerCookieAnalysisTool(server *mcp.Server, logger *zap.Logger) {
	if server == nil {
		return
	}
	if logger == nil {
		logger = zap.NewNop()
	}
	tool := toolapi.Tool{
		Name:             mcp.ToolAnalyzeCookies,
		ShortDescription: "Check Set-Cookie headers against public-suffix boundaries and the engagement's scope.",
		Description: "Analyze Set-Cookie header values from a target host against the Public Suffix List and the " +
			"active engagement's scope. Flags a Domain= attribute set at or above a public suffix, one wider than the " +
			"in-scope domains, or one that does not domain-match the serving host. Local analysis only; cookie values " +
			"are never returned or stored.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"host": map[string]interface{}{"type": "string", "description": "Host that served the Set-Cookie headers (required)."},
				"set_cookie": map[string]interface{}{
					"type":        "array",
					"items":       map[string]interface{}{"type": "string"},
					"description": "Raw Set-Cookie header values (required; a single string is also accepted).",
				},
			},
			"required": []string{"host", "set_cookie"},
		},
	}
	server.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		host := strings.TrimSpace(stringArg(args["host"]))
		if host == "" {
			return errResult("host is required: name the host that served the Set-Cookie headers."), nil
		}
		headers, err := cookieHeaderArgs(args["set_cookie"])
		if err != nil {
			return errResult(err.Error()), nil
		}
		scope, engID := sandbox.ScopeFromContext(ctx)
		if engID == 0 {
			return errResult("No active engagement. Call start_engagement first: cookie scope is checked against the engagement's scope."), nil
		}
		analysis := cookiescope.Analyze(host, headers, scope)
		logger.Info("Cookie scope analyzed",
			zap.Int64("engagement_id", engID), zap.String("host", analysis.Host),
			zap.Int("checked", analysis.Checked), zap.Int("flagged", analysis.Flagged))
		return jsonResult(analysis), nil
	})
}

func cookieHeaderArgs(raw interface{}) ([]string, error) {
	var values []string
	switch v := raw.(type) {
	case string:
		values = []string{v}
	case []string:
		values = append(values, v...)
	case []interface{}:
		for _, item := range v {
			s, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("set_cookie must be a list of strings")
			}
			values = append(values, s)
		}
	default:
		return nil, fmt.Errorf("set_cookie must be a string or list of strings")
	}
	out := make([]string, 0, len(values))
	for _, v := range values {
		if len(v) > 16<<10 {
			return nil, fmt.Errorf("a Set-Cookie header is too large")
		}
		if strings.TrimSpace(v) == "" {
			continue
		}
		out = append(out, v)
		if len(out) > maxCookieHeaders {
			return nil, fmt.Errorf("at most %d Set-Cookie headers per call", maxCookieHeaders)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("set_cookie is required: pass at least one raw Set-Cookie header")
	}
	return out, nil
}
