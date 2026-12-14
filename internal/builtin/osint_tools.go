package builtin

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/egress"
	"tester-harness/internal/mcp"
	"tester-harness/internal/osint"
	"tester-harness/internal/toolapi"

	"go.uber.org/zap"
)

const (
	osintToolTimeout    = 60 * time.Second
	osintResultCap      = 50
	osintMaxOutputBytes = 64 * 1024
)

// censysDisabled is censys_search's answer until it is rebuilt on the current
// Censys API.
const censysDisabled = "censys_search is disabled: the Censys Legacy Search API it used was decommissioned " +
	"on 2026-09-30. It will be rebuilt on the current Censys API."

func observeOSINTHealth(ctx context.Context, health *pgdb.BackendHealthStore, provider string, status int, err error) {
	if health == nil {
		return
	}
	if err != nil {
		health.ObserveCompletion(ctx, provider, 0, err.Error())
		return
	}
	health.ObserveCompletion(ctx, provider, status, "")
}

func osintResultText(summary map[string]any, results []any, maxBytes int) *toolapi.ToolResult {
	full := len(results)
	n := full
	for {
		shown := results[:n]
		summary["results"] = shown
		summary["returned"] = n
		summary["result_truncated"] = n < full
		body, err := json.MarshalIndent(summary, "", "  ")
		if err != nil {
			return errResult(fmt.Sprintf("internal: marshal osint result: %v", err))
		}
		if len(body) <= maxBytes || n <= 1 {
			return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: string(body)}}}
		}
		n /= 2
	}
}

func bodySnippet(body []byte) string {
	const limit = 400
	s := strings.TrimSpace(string(body))
	if len(s) > limit {
		return s[:limit] + "…"
	}
	return s
}

// registerOSINTTools exposes the keyed OSINT lookups. They run in the harness
// process, so their client comes from the egress governor under its Feed
// policy: the public OSINT services only.
func registerOSINTTools(mcpServer *mcp.Server, secrets *osint.Secrets, health *pgdb.BackendHealthStore, gov *egress.Governor, logger *zap.Logger) {
	client := gov.FeedClient(egress.Timeout(envDuration("OSINT_HTTP_TIMEOUT", 30*time.Second)), egress.Purpose("osint"))
	registerOSINTToolsWith(mcpServer, secrets, health, client, logger)
}

// registerOSINTToolsWith registers the OSINT tools over the given client.
func registerOSINTToolsWith(mcpServer *mcp.Server, secrets *osint.Secrets, health *pgdb.BackendHealthStore, httpClient *http.Client, logger *zap.Logger) {

	shodanTool := toolapi.Tool{
		Name:             "shodan_search",
		ShortDescription: "Search Shodan for internet-exposed hosts/services (server-side; key from Vault).",
		Description: "Query Shodan's index of internet-connected devices by banner, port, product, org, ASN, CIDR, CVE, " +
			"SSL cert, or HTTP content. Runs server-side in the agent (the API key is read from Vault, never the sandbox). " +
			"Returns matched hosts (capped per page — use `page` for more) plus facets.\n\n" +
			"Query syntax (Shodan dorks): `port:22`, `product:\"Apache httpd\"`, `org:\"Google\"`, `net:8.8.8.0/24`, " +
			"`country:\"US\"`, `http.title:\"admin\"`, `ssl.cert.subject.cn:\"example.com\"`, `vuln:CVE-2021-44228`. " +
			"Combine with spaces (AND); negate with `-`.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"query": map[string]interface{}{
					"type":        "string",
					"description": "Shodan search query, e.g. `apache country:\"US\" port:443` (required).",
				},
				"page": map[string]interface{}{
					"type":        "integer",
					"description": "Result page (1-based). Default 1. Free tier is page 1 only.",
				},
			},
			"required": []string{"query"},
		},
	}
	mcpServer.RegisterTool(shodanTool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		query, _ := args["query"].(string)
		if strings.TrimSpace(query) == "" {
			return errResult("Missing `query`."), nil
		}
		page := 1
		if v, ok := toInt64(args["page"]); ok {
			page = clampInt(int(v), 1, 100)
		}
		key, err := secrets.ShodanKey(ctx)
		if err != nil {
			return errResult("Shodan API key not configured. Add it in OSINT Keys (or set SHODAN_API_KEY)."), nil
		}
		ctx, cancel := context.WithTimeout(ctx, osintToolTimeout)
		defer cancel()
		status, body, err := osint.ShodanSearch(ctx, httpClient, key, query, page)
		observeOSINTHealth(ctx, health, osint.ProviderShodan, status, err)
		if err != nil {
			return errResult("Shodan request failed: " + err.Error()), nil
		}
		if status != http.StatusOK {
			return errResult(fmt.Sprintf("Shodan returned HTTP %d: %s", status, bodySnippet(body))), nil
		}
		var parsed map[string]any
		if err := json.Unmarshal(body, &parsed); err != nil {
			return errResult("Shodan returned unparseable JSON: " + err.Error()), nil
		}
		matches, _ := parsed["matches"].([]any)
		if len(matches) > osintResultCap {
			matches = matches[:osintResultCap]
		}
		logger.Debug("shodan_search", zap.String("query", query), zap.Int("page", page))
		return osintResultText(map[string]any{
			"provider": "shodan",
			"query":    query,
			"page":     page,
			"total":    parsed["total"],
			"facets":   parsed["facets"],
		}, matches, osintMaxOutputBytes), nil
	})

	// censys_search stays registered so roles that list it keep loading, but
	// the Censys Legacy Search API it called was decommissioned; it answers
	// with that notice and makes no request until it is rebuilt.
	censysTool := toolapi.Tool{
		Name:             "censys_search",
		ShortDescription: "Disabled: the Censys Legacy Search API it used was decommissioned.",
		Description: censysDisabled + " Calling it makes no request and reads no credentials. " +
			"Use shodan_search or the keyless osint_sweep for passive host data meanwhile.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"query": map[string]interface{}{
					"type":        "string",
					"description": "Ignored while the tool is disabled.",
				},
			},
		},
	}
	mcpServer.RegisterTool(censysTool, func(context.Context, map[string]interface{}) (*toolapi.ToolResult, error) {
		return errResult(censysDisabled), nil
	})

	logger.Info("server-side OSINT tools registered",
		zap.Strings("tools", []string{"shodan_search", "censys_search"}))
}
