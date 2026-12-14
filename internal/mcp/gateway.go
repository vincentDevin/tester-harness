package mcp

import (
	"context"
	"fmt"

	"tester-harness/internal/toolapi"
)

// ExecSourceGateway is the execution source recorded for calls that arrive over
// a non-MCP protocol adapter (the REST/OpenAPI/OpenAI-compatible tool gateway).
// It is a third caller of the single gated path, alongside mcp_external and agent.
const ExecSourceGateway = "rest_gateway"

// ExecSourceOperator is the execution source recorded for a tool an operator
// runs from the console, such as a command line sent to a tmux session.
const ExecSourceOperator = "operator"

// CallToolAsOperator runs a tool for an operator through the same gated path
// as an agent's call: scope, rules, hold, approval, recording. The engagement
// is the one bound on ctx.
func (s *Server) CallToolAsOperator(ctx context.Context, name string, args map[string]interface{}) (*toolapi.ToolResult, string, error) {
	return s.executeTool(context.WithValue(ctx, operatorCallKey{}, true), name, args, ExecSourceOperator, nil)
}

type operatorCallKey struct{}

// IsOperatorCall reports whether ctx is a tool call an operator made from the
// console (CallToolAsOperator), not an agent's: a tool may then attribute what
// it records to the operator named in its arguments.
func IsOperatorCall(ctx context.Context) bool {
	on, _ := ctx.Value(operatorCallKey{}).(bool)
	return on
}

// allowedToolForACL mirrors allowedTool for a context-bound ACL (as set by
// WithDefaultToolACL from a client-agent's role). An empty ACL is unrestricted;
// always-allowed control-plane tools are exempt — exactly the allow-list the MCP
// wire path enforces, so an adapter grants no tool the wire path would refuse.
func allowedToolForACL(acl []string, name string) bool {
	if len(acl) == 0 {
		return true
	}
	if _, ok := alwaysAllowedTools[name]; ok {
		return true
	}
	for _, t := range acl {
		if t == name {
			return true
		}
	}
	return false
}

// ToolDefsForContext returns the tool definitions callable under the context's
// bound tool-ACL. Adapters use it to list tools honestly per role (a role sees
// only the tools it may call, the same set tools/list returns on the wire).
func (s *Server) ToolDefsForContext(ctx context.Context) []toolapi.Tool {
	acl := DefaultToolACLFromContext(ctx)
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]toolapi.Tool, 0, len(s.toolDefs))
	for name, def := range s.toolDefs {
		if allowedToolForACL(acl, name) {
			out = append(out, def)
		}
	}
	return out
}

// CallToolFromGateway executes a tool on behalf of a non-MCP adapter. It is a
// thin translation in front of the SAME gated path: it enforces the context's
// tool-ACL (the allow-list the MCP wire path applies), then runs executeTool so
// the governor, scope, approval, redaction and recording all apply unchanged.
// It never bypasses a gate — an adapter is strictly ≤ the wire path in privilege.
// conn (from GatewayConnection) attributes the call to its client; it may be nil.
func (s *Server) CallToolFromGateway(ctx context.Context, conn *Connection, name string, args map[string]interface{}) (*toolapi.ToolResult, string, error) {
	if !allowedToolForACL(DefaultToolACLFromContext(ctx), name) {
		s.notifyToolACLReject(conn, name, "tool not in this connection's role allow-list")
		return nil, "", fmt.Errorf("tool %q is not permitted for this client-agent's role", name)
	}
	return s.executeTool(ctx, name, args, ExecSourceGateway, conn)
}
