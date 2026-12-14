package execgate

import (
	"context"
	"fmt"

	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"
)

// RuleNoEngagement is the rejection rule for a target-touching call made with
// no engagement bound.
const RuleNoEngagement = "no_engagement"

// SetRequireEngagement makes target-touching tools refuse to run without a
// bound engagement. The composed harness always sets it true as part of the
// immutable accountability floor; with no engagement the scope is empty and
// the gate would otherwise allow anything.
func (e *Executor) SetRequireEngagement(required bool) {
	e.requireEngagement = required
}

// requireBoundEngagement returns a refusal when an engagement is required and
// none is bound; nil means proceed.
func (e *Executor) requireBoundEngagement(ctx context.Context, toolName string) *toolapi.ToolResult {
	if !e.requireEngagement {
		return nil
	}
	if _, engID := sandbox.ScopeFromContext(ctx); engID > 0 {
		return nil
	}
	reason := "no engagement is bound"
	e.rejected(ctx, toolName, RuleNoEngagement, nil, reason)
	return errorResult(fmt.Sprintf(
		"%s reaches targets and needs an engagement: %s. Call start_engagement first (a finished engagement "+
			"no longer authorizes tools). Tools that only analyse local data declare touches_target: false; "+
			"the accountability floor does not allow target-touching calls without an engagement.", toolName, reason))
}

// RuleEngagementOnHold is the rejection rule for a call that could reach the
// target while the operator holds the engagement.
const RuleEngagementOnHold = "engagement_on_hold"

// requireNotHeld refuses a call that could reach the target while the
// operator holds the bound engagement. A dry run plans without executing, so
// it may run.
func (e *Executor) requireNotHeld(ctx context.Context, toolName string, reachesTarget bool) *toolapi.ToolResult {
	held, reason := sandbox.HeldFromContext(ctx)
	if !reachesTarget || !held {
		return nil
	}
	if scope, _ := sandbox.ScopeFromContext(ctx); e.dryRun(scope) {
		return nil
	}
	why := "the operator has put this engagement on hold"
	if reason != "" {
		why += " (" + reason + ")"
	}
	e.rejected(ctx, toolName, RuleEngagementOnHold, nil, why)
	return errorResult(fmt.Sprintf(
		"%s can reach the target, and %s. Nothing that reaches the target runs until the operator releases the "+
			"hold; passive recon and tools that never touch a target still run. Do not retry this by another route: "+
			"wait for the release.", toolName, why))
}

// RuleRoEUnsigned is the rejection rule for a call that could reach the target
// while the engagement's Rules of Engagement are unsigned.
const RuleRoEUnsigned = "roe_unsigned"

// requireSignedRoE refuses a call that could reach the target while the bound
// engagement is planned. A dry run plans without executing, so it may run.
func (e *Executor) requireSignedRoE(ctx context.Context, toolName string, reachesTarget bool) *toolapi.ToolResult {
	if !reachesTarget || !sandbox.PlannedFromContext(ctx) {
		return nil
	}
	if scope, _ := sandbox.ScopeFromContext(ctx); e.dryRun(scope) {
		return nil
	}
	reason := "the engagement's Rules of Engagement are not signed"
	e.rejected(ctx, toolName, RuleRoEUnsigned, nil, reason)
	return errorResult(fmt.Sprintf(
		"%s can reach the target, and this engagement is planned: %s. Until the operator signs them, only "+
			"passive recon (tools marked passive, which query third-party sources only) and tools that never touch "+
			"a target may run. Draft the Rules of Engagement with propose_roe and ask the operator to sign them.", toolName, reason))
}
