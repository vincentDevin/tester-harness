package execgate

import (
	"context"
	"fmt"

	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"
)

// RuleRoEClassRequired refuses a call without the required signed RoE opt-in.
const RuleRoEClassRequired = "roe_class_required"

// RoEClassPolicy checks opt-ins against the signed RoE currently in force.
type RoEClassPolicy interface {
	PermitsDangerousClass(ctx context.Context, engagementID, roeID int64, class string) (bool, error)
}

// SetRoEClassPolicy sets the reader for class opt-ins. With no reader, required classes are refused.
func (e *Executor) SetRoEClassPolicy(policy RoEClassPolicy) { e.roeClasses = policy }

func (e *Executor) requireRoEClass(ctx context.Context, toolName string) *toolapi.ToolResult {
	tool := e.toolIndex[toolName]
	if tool == nil || tool.RequiresRoEClass == "" {
		return nil
	}
	if e.signedClassPermits(ctx, toolName) {
		return nil
	}
	class := tool.RequiresRoEClass
	reason := fmt.Sprintf("permission for %q could not be confirmed in the engagement's active operator-signed Rules of Engagement", class)
	e.rejected(ctx, toolName, RuleRoEClassRequired, nil, reason)
	return errorResult(fmt.Sprintf("%s refused because %s. Ask the operator to check permitted_dangerous_classes in the signed RoE.", toolName, reason))
}

// signedClassPermits reports whether the signed RoE in force names the
// dangerous class the tool requires. A signed class is the standing
// authorization for that class: the high-risk fallback does not ask again.
// The signature remains the only way to add a class; this only reads it.
func (e *Executor) signedClassPermits(ctx context.Context, toolName string) bool {
	tool := e.toolIndex[toolName]
	if tool == nil || tool.RequiresRoEClass == "" || e.roeClasses == nil {
		return false
	}
	engagementID, _, _ := sandbox.AttributionFromContext(ctx)
	ref := sandbox.RoEFromContext(ctx)
	if engagementID <= 0 || ref.RoEID <= 0 {
		return false
	}
	permitted, err := e.roeClasses.PermitsDangerousClass(ctx, engagementID, ref.RoEID, tool.RequiresRoEClass)
	return err == nil && permitted
}
