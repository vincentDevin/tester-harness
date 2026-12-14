package proof_test

import (
	"testing"

	"tester-harness/internal/execgate"
	"tester-harness/internal/proof"
	"tester-harness/internal/sandbox"
)

// Every rule that refuses a call has a certain cause; a rule that holds a
// call for the operator has none, because the operator's decision is the
// cause.
func TestEveryRefusalRuleHasACause(t *testing.T) {
	t.Parallel()
	for rule, want := range map[string]proof.Cause{
		sandbox.RuleForbiddenTool: proof.CausePolicy, sandbox.RuleDenyTarget: proof.CausePolicy,
		sandbox.RuleOutOfScope: proof.CausePolicy, sandbox.RuleTimeWindow: proof.CausePolicy,
		sandbox.RuleRateLimit: proof.CausePolicy, execgate.RuleInterceptDeny: proof.CausePolicy,
		execgate.RuleInterceptUnavailable: proof.CausePolicy, execgate.RuleUnsafeShell: proof.CausePolicy,
		execgate.RuleEngagementOnHold: proof.CausePolicy, execgate.RuleRoEUnsigned: proof.CausePolicy,
		execgate.RuleNoEngagement: proof.CausePolicy, execgate.RuleLocalTransport: proof.CausePolicy,

		execgate.RuleApprovalDenied: proof.CauseApproval, execgate.RuleApprovalExpired: proof.CauseApproval,
		execgate.RuleApprovalUnavailable: proof.CauseApproval,

		sandbox.RuleOutOfAuthorization: proof.CauseAuthorization, sandbox.RuleAuthorizationExpired: proof.CauseAuthorization,

		execgate.RuleDeviationDenied: proof.CausePlan, execgate.RuleDeviationBudgetExhausted: proof.CausePlan,
		execgate.RuleDeviationUnavailable: proof.CausePlan,
	} {
		if got, ok := proof.CauseForRule(rule); !ok || got != want {
			t.Errorf("%s = %s, %v; want %s", rule, got, ok, want)
		}
	}
	for _, rule := range []string{execgate.RuleInterceptAsk, sandbox.RuleRequiresApproval, execgate.RuleTargetSwitch,
		execgate.RuleScheduledJob, execgate.RuleAlertDestination, execgate.RuleBeaconDeploy, execgate.RulePayloadBuild} {
		if c, ok := proof.CauseForRule(rule); ok {
			t.Errorf("%s holds for the operator, but has cause %s", rule, c)
		}
	}
}
