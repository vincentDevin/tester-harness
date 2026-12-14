package execgate

import (
	"context"
	"fmt"
	"strings"

	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"

	"go.uber.org/zap"
)

type PlanObserver func(ctx context.Context, action PlannedAction)

type PlannedAction struct {
	EngagementID int64
	Tool         string

	Argv []string

	WouldRequireApproval bool

	ApprovalReason string
}

func (e *Executor) dryRun(scope sandbox.Scope) bool {
	return e.safeMode || scope.DryRun
}

func (e *Executor) planInsteadOfExecute(ctx context.Context, toolName string, argv []string, gate sandbox.Decision) *toolapi.ToolResult {
	_, engagementID := sandbox.ScopeFromContext(ctx)
	masked := e.maskArgv(toolName, argv)

	action := PlannedAction{
		EngagementID:         engagementID,
		Tool:                 toolName,
		Argv:                 masked,
		WouldRequireApproval: gate.RequiresApproval,
		ApprovalReason:       gate.Reason,
	}
	if e.planObserver != nil {
		e.planObserver(ctx, action)
	}
	e.logger.Info("Dry run: action planned, not executed",
		zap.String("tool", toolName), zap.Int64("engagement_id", engagementID),
		zap.Bool("would_require_approval", gate.RequiresApproval))

	var b strings.Builder
	b.WriteString("DRY RUN — this action was PLANNED, NOT EXECUTED. Nothing was sent to the target.\n\n")
	fmt.Fprintf(&b, "Would have run: %s %s\n", toolName, strings.Join(masked, " "))
	if gate.RequiresApproval {
		fmt.Fprintf(&b, "\nIn a live run this action would first require operator approval (%s).\n", gate.Reason)
	}
	b.WriteString("\nThere is NO output because nothing ran. Do not infer a result from that: " +
		"absence of output here is not evidence that the target is unaffected, secure, or unreachable. " +
		"Continue planning the rest of the methodology, and do not record findings from planned actions.")

	return &toolapi.ToolResult{
		Content: []toolapi.Content{{Type: "text", Text: b.String()}},

		IsError: false,
	}
}
