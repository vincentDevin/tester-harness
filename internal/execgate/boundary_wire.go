package execgate

import (
	"tester-harness/internal/boundary"
	"tester-harness/internal/toolapi"
)

// SetUntrustedBoundary toggles wrapping of successful tool output in an
// untrusted-data boundary before it is returned to the MCP client. serve wires
// this from HARNESS_UNTRUSTED_BOUNDARY (default on).
func (e *Executor) SetUntrustedBoundary(enabled bool) {
	e.boundary = enabled
}

// maybeWrapUntrusted frames a successful tool result's text content as untrusted
// data. Harness-authored error/rejection messages (IsError) are left alone — the
// brain should read those as control-plane guidance, not external data. Only the
// per-tool handler calls this, so control-plane builtin tools are never wrapped.
func (e *Executor) maybeWrapUntrusted(toolName string, res *toolapi.ToolResult) {
	if !e.boundary || res == nil || res.IsError {
		return
	}
	for i := range res.Content {
		if res.Content[i].Type == "text" && res.Content[i].Text != "" {
			res.Content[i].Text = boundary.Wrap(toolName, res.Content[i].Text)
		}
	}
}

// failureOutput renders the stdout/stderr captured from a failed run. A target
// can force a non-zero exit, so this text is as untrusted as a successful run's
// and gets the same framing; the harness-authored error line around it stays
// unframed.
func (e *Executor) failureOutput(toolName string, output []byte) string {
	if !e.boundary || len(output) == 0 {
		return string(output)
	}
	return boundary.Wrap(toolName, string(output))
}
