package builtin

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/grpcwire"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"
)

// maxCitedExchanges bounds how many exchanges one finding cites.
const maxCitedExchanges = 50

func registerHTTPExchangeTools(mcpServer *mcp.Server, store *pgdb.HTTPExchanges, logger *zap.Logger) {
	tool := toolapi.Tool{
		Name: mcp.ToolListHTTPExchanges,
		Description: "List the HTTP exchanges your tools made with this engagement's targets. They are recorded only when the signed Rules of Engagement " +
			"turn HTTP capture on, and appear once each tool call finishes. Each line starts with the exchange's id: cite the ones that prove a finding " +
			"with record_vulnerability's exchange_ids. The full request and response are kept as evidence.",
		ShortDescription: "List the engagement's captured HTTP exchanges",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"host":         map[string]interface{}{"type": "string", "description": "Only exchanges with this host"},
				"path_prefix":  map[string]interface{}{"type": "string", "description": "Only exchanges whose path starts with this, e.g. /api/"},
				"status":       map[string]interface{}{"type": "integer", "description": "Only exchanges answered with this status"},
				"execution_id": map[string]interface{}{"type": "string", "description": "Only exchanges from this tool run"},
				"protocol": map[string]interface{}{"type": "string", "enum": []string{"HTTP/1.1", "HTTP/2.0"},
					"description": "Only exchanges whose client spoke this protocol (gRPC is HTTP/2.0)"},
				"limit": map[string]interface{}{"type": "integer", "description": "At most this many, oldest first (default 50, up to 500)"},
			},
		},
	}
	handler := func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		engID, _, _ := sandbox.AttributionFromContext(ctx)
		if engID == 0 {
			return errResult("No active engagement. Call start_engagement first: captured HTTP belongs to an engagement."), nil
		}
		if store == nil {
			return errResult("Captured HTTP needs the database, which is not configured."), nil
		}
		status, _ := args["status"].(float64)
		limit, _ := args["limit"].(float64)
		list, err := store.List(ctx, pgdb.ListHTTPExchangesInput{
			EngagementID: engID, Host: stringArg(args["host"]), PathPrefix: stringArg(args["path_prefix"]),
			Status: int(status), ExecutionID: stringArg(args["execution_id"]), Protocol: stringArg(args["protocol"]), Limit: int(limit),
		})
		if err != nil {
			logger.Warn("Could not list captured HTTP", zap.Int64("engagement_id", engID), zap.Error(err))
			return errResult(fmt.Sprintf("Could not list captured HTTP: %v", err)), nil
		}
		if len(list) == 0 {
			return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: "No captured HTTP exchanges match. Capture runs only when the " +
				"signed Rules of Engagement turn evidence.http_capture on and the egress gateway is enabled; exchanges appear after each tool call finishes."}}}, nil
		}
		var b strings.Builder
		fmt.Fprintf(&b, "%d captured HTTP exchange(s), oldest first:\n", len(list))
		for _, x := range list {
			b.WriteString(exchangeLine(x))
			b.WriteByte('\n')
		}
		return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: b.String()}}}, nil
	}
	mcpServer.RegisterTool(tool, handler)
}

// exchangeLine is one exchange as list_http_exchanges shows it.
func exchangeLine(x pgdb.HTTPExchange) string {
	var b strings.Builder
	fmt.Fprintf(&b, "#%d  %s  ", x.ID, x.StartedAt.UTC().Format("15:04:05"))
	switch {
	case x.Tunnelled:
		fmt.Fprintf(&b, "%s  tunnelled, not intercepted", x.Host)
	case x.Method == "":
		b.WriteString(x.Host)
	default:
		status := "no response"
		if x.Status != nil {
			status = fmt.Sprint(*x.Status)
		}
		fmt.Fprintf(&b, "%s %s%s  %s", x.Method, x.Host, x.Path, status)
		if x.Protocol == "HTTP/2.0" {
			b.WriteString("  HTTP/2")
		}
		if x.GRPCStatus != nil {
			fmt.Fprintf(&b, "  grpc-status %d", *x.GRPCStatus)
			if name := grpcwire.CodeName(*x.GRPCStatus); name != "" {
				fmt.Fprintf(&b, " (%s)", name)
			}
		}
		fmt.Fprintf(&b, "  %d ms", x.DurationMS)
	}
	if x.ExecutionID != "" {
		fmt.Fprintf(&b, "  run %s", x.ExecutionID)
		if x.ExecutionMatch == pgdb.ExecutionMatchOverlap {
			b.WriteString(" (calls overlapped)")
		}
	}
	if x.Error != "" {
		fmt.Fprintf(&b, "  error: %s", x.Error)
	}
	return b.String()
}

// exchangeIDs reads record_vulnerability's exchange_ids: positive integers,
// each once.
func exchangeIDs(raw any) ([]int64, error) {
	if raw == nil {
		return nil, nil
	}
	list, ok := raw.([]any)
	if !ok {
		return nil, errors.New("exchange_ids must be a list of exchange ids from list_http_exchanges")
	}
	if len(list) > maxCitedExchanges {
		return nil, fmt.Errorf("a finding cites at most %d exchanges", maxCitedExchanges)
	}
	seen := map[int64]bool{}
	var out []int64
	for _, v := range list {
		f, ok := v.(float64)
		if !ok || f < 1 || f != math.Trunc(f) || f > math.MaxInt64/2 {
			return nil, fmt.Errorf("exchange id %v is not an exchange id from list_http_exchanges", v)
		}
		if id := int64(f); !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out, nil
}
