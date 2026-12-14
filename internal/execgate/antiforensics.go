package execgate

import (
	"context"
	"fmt"

	"tester-harness/internal/accountability"
	"tester-harness/internal/toolapi"
)

// RuleAntiForensics is the hard prohibition against erasing or tampering with
// a target's records. It is not subject to approval or an RoE allow rule: the
// harness minimizes the footprint it creates and never erases the footprint it
// leaves, its own or the target's.
const RuleAntiForensics = "anti_forensics_prohibited"

func (e *Executor) requireNoAntiForensics(ctx context.Context, toolName string, argv []string) *toolapi.ToolResult {
	bad, reason := accountability.IsAntiForensics(argv)
	if !bad {
		return nil
	}
	return e.refuseAntiForensics(ctx, toolName, argv, reason)
}

func (e *Executor) requireNoAntiForensicsShell(ctx context.Context, toolName, line string) *toolapi.ToolResult {
	bad, reason := accountability.IsAntiForensicsShell(line)
	if !bad {
		return nil
	}
	return e.refuseAntiForensics(ctx, toolName, tokenizeShellWords(line), reason)
}

func (e *Executor) refuseAntiForensics(ctx context.Context, toolName string, argv []string, reason string) *toolapi.ToolResult {
	masked := e.maskArgv(toolName, argv)
	e.rejected(ctx, toolName, RuleAntiForensics, masked, reason)
	return errorResult(fmt.Sprintf(
		"Rules of engagement (%s) rejected this %s: %s. The harness never erases or tampers with its own record "+
			"or a target's: minimize the footprint it creates; never erase the footprint it leaves. This is a hard "+
			"prohibition — approval and an allow rule cannot override it.",
		RuleAntiForensics, toolName, reason))
}
