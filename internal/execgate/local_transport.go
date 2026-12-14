package execgate

import (
	"context"
	"fmt"

	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"
)

// SetLocalTransportAllowed controls whether tools may run with the local
// transport (no sandbox): on the harness host, as the harness user, with its
// config, credentials and Docker socket in reach. serve allows it only with
// sandbox.allow_local or SANDBOX_ALLOW_LOCAL.
func (e *Executor) SetLocalTransportAllowed(allowed bool) {
	e.refuseLocal = !allowed
}

// localTransportRefusal returns a refusal when the call would run on the host
// and that is not allowed; nil means proceed.
func (e *Executor) localTransportRefusal(ctx context.Context, toolName string) *toolapi.ToolResult {
	if !e.refuseLocal || sandbox.DeriveTransport(e.sandboxFor(ctx)) != sandbox.TransportLocal {
		return nil
	}
	NoteRefusal(ctx, RuleLocalTransport)
	return errorResult(fmt.Sprintf(
		"%s would run on the harness host because the sandbox is disabled, and local execution is not allowed. "+
			"Enable the sandbox, or set sandbox.allow_local: true (SANDBOX_ALLOW_LOCAL=true) to run tools on this host.", toolName))
}
