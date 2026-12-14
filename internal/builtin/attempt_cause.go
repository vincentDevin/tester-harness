package builtin

import (
	"cmp"
	"context"
	"fmt"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/execgate"
	"tester-harness/internal/proof"
)

// Exploit-tool refusals of the agent's input and of the signed plan.
const (
	ruleSandboxName    = "sandbox_name"
	ruleCatalogueMiss  = "catalogue_miss"
	ruleBadPredicate   = "bad_predicate"
	ruleNoAuthz        = "no_authorization"
	rulePlanUnreadable = "plan_unreadable"
	ruleSandboxOS      = "sandbox_os"
)

// attribution is why an attempt did not succeed and how that is known.
type attribution struct {
	cause proof.Cause
	basis string
	set   string
}

// byRule attributes a refusal to the rule that made it. A rule the gate
// adds before the cause map knows it is still a gate's refusal: policy.
func byRule(rule string) attribution {
	cause, ok := proof.CauseForRule(rule)
	switch {
	case !ok:
		return attribution{cause: proof.CausePolicy, basis: "gate:" + rule}
	case cause == proof.CauseAgentInput:
		return attribution{cause: cause, basis: "input:" + rule}
	}
	return attribution{cause: cause, basis: "gate:" + rule}
}

// approvalRule is the rule an approval request that was not granted refused
// by: denied, or left unanswered until it expired.
func approvalRule(req *pgdb.ApprovalRequest) string {
	if req == nil {
		return ""
	}
	switch req.Status {
	case pgdb.ApprovalDenied:
		return execgate.RuleApprovalDenied
	case pgdb.ApprovalExpired, pgdb.ApprovalPending:
		return execgate.RuleApprovalExpired
	}
	return ""
}

// refusalRecord is what the gate recorded about a call (execgate.Refusal).
type refusalRecord interface {
	Rule() string
	ExecFailure() (failed bool, exitCode *int, timedOut bool)
}

// attributeAttempt says why an attempt that was let through to the tool did
// not succeed. Certain facts come first: the rule that refused it inside the
// call, the operator's answer, a hold or abort of the engagement while it
// ran, a tool that timed out or was missing. Then what its output shows, and
// otherwise the honest default.
func attributeAttempt(ctx context.Context, d exploitDeps, engID int64, refusal refusalRecord, approval *pgdb.ApprovalRequest, output string) attribution {
	if rule := cmp.Or(refusal.Rule(), approvalRule(approval)); rule != "" {
		return byRule(rule)
	}
	if d.engagements != nil {
		if e, err := d.engagements.Get(ctx, engID); err == nil {
			switch {
			case e.HeldAt != nil:
				return attribution{cause: proof.CausePolicy, basis: "operator:hold"}
			case e.Status == pgdb.EngagementAborted:
				return attribution{cause: proof.CausePolicy, basis: "operator:abort"}
			}
		}
	}
	failed, exitCode, timedOut := refusal.ExecFailure()
	switch {
	case timedOut:
		return attribution{cause: proof.CauseToolError, basis: "exec:timeout"}
	case failed && exitCode != nil && (*exitCode == 126 || *exitCode == 127):
		return attribution{cause: proof.CauseToolError, basis: fmt.Sprintf("exec:exit:%d", *exitCode)}
	}
	if cause, id := proof.Attribute(output); id != "" {
		return attribution{cause: cause, basis: "signature:" + id, set: proof.SignatureSet()}
	}
	if failed {
		basis := "exec:failed"
		if exitCode != nil {
			basis = fmt.Sprintf("exec:exit:%d", *exitCode)
		}
		return attribution{cause: proof.CauseToolError, basis: basis}
	}
	return attribution{cause: proof.CauseUnexplained, basis: "signature:none", set: proof.SignatureSet()}
}
