package execgate

import (
	"context"
	"strings"

	"go.uber.org/zap"

	"tester-harness/internal/intercept"
	"tester-harness/internal/roe"
	"tester-harness/internal/sandbox"
)

// Rejection rules raised by the operator's intercept rules.
const (
	RuleInterceptDeny        = "intercept_deny"
	RuleInterceptAsk         = "intercept_ask"
	RuleInterceptUnavailable = "intercept_unavailable"
)

// InterceptRules supplies the enabled rules that apply to an engagement, in
// evaluation order.
type InterceptRules interface {
	Active(ctx context.Context, engagementID int64) ([]intercept.Rule, error)
}

// SetInterceptRules applies the operator's allow/ask/deny rules to every call
// made under a bound engagement. strict asks about every command no rule
// decides; otherwise only high-risk ones ask.
func (e *Executor) SetInterceptRules(rules InterceptRules, strict bool) {
	e.interceptRules, e.interceptStrict = rules, strict
}

// InterceptOptions is how the gate treats commands no rule decides; anything
// that previews a decision uses the same options.
func InterceptOptions(strict bool) intercept.Options {
	return intercept.Options{Strict: strict, HighRisk: sandbox.IsHighRiskTool}
}

// signedClassOptions drops the high-risk fallback for a tool the signed RoE
// names as a dangerous class: the signature is the standing authorization, so
// no rule must allow it first. Strict mode still asks, and explicit ask/deny
// rules, the engagement's approval clause and the hard denies still apply.
func (e *Executor) signedClassOptions(ctx context.Context, toolName string) intercept.Options {
	opt := InterceptOptions(e.interceptStrict)
	if !e.signedClassPermits(ctx, toolName) {
		return opt
	}
	base := opt.HighRisk
	opt.HighRisk = func(name string) bool {
		return !strings.EqualFold(name, toolName) && base(name)
	}
	return opt
}

// interceptDecision applies the rules to call. final is true when the
// decision stands as is: a deny, an ask, or an allow rules gave every
// command, which supersedes the engagement's own approval clauses. Rules that
// cannot be loaded or evaluated deny.
func (e *Executor) interceptDecision(ctx context.Context, engagementID int64, call intercept.Call) (d sandbox.Decision, final bool) {
	rules, err := e.interceptRules.Active(ctx, engagementID)
	var v intercept.Verdict
	if err == nil {
		v, err = intercept.Evaluate(rules, call, e.signedClassOptions(ctx, call.Tool))
	}
	if err != nil {
		e.logger.Error("Intercept rules unavailable; denying the call",
			zap.String("tool", call.Tool), zap.Int64("engagement_id", engagementID), zap.Error(err))
		return sandbox.Decision{Rule: RuleInterceptUnavailable,
			Reason: "the operator's command rules could not be checked"}, true
	}
	switch v.Action {
	case intercept.Deny:
		return sandbox.Decision{Rule: RuleInterceptDeny, Reason: e.maskText(v.Reason)}, true
	case intercept.Ask:
		d := sandbox.Decision{RequiresApproval: true, Rule: RuleInterceptAsk, Reason: e.maskText(v.Reason)}
		if v.Rule == nil {
			// No rule decided it, so the fallback asked: nothing planned for it.
			d.Deviation = roe.DeviationTool
		}
		return d, true
	}
	return sandbox.Decision{Allowed: true}, v.Decided
}
