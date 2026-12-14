package builtin

import (
	"context"
	"testing"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/proof"
)

// fakeRefusal is what the gate recorded about a call.
type fakeRefusal struct {
	rule     string
	failed   bool
	exitCode *int
	timedOut bool
}

func (f fakeRefusal) Rule() string { return f.rule }
func (f fakeRefusal) ExecFailure() (bool, *int, bool) {
	return f.failed, f.exitCode, f.timedOut
}

func exit(n int) *int { return &n }

// Certain facts outrank what the output shows; output no signature knows is
// unexplained, under the signature set that read it.
func TestAttributeAttemptPrecedence(t *testing.T) {
	t.Parallel()
	refused := "curl: (7) Failed to connect: Connection refused"
	for name, c := range map[string]struct {
		refusal  fakeRefusal
		approval *pgdb.ApprovalRequest
		output   string
		cause    proof.Cause
		basis    string
	}{
		"a gate rule":           {refusal: fakeRefusal{rule: "out_of_scope"}, output: refused, cause: proof.CausePolicy, basis: "gate:out_of_scope"},
		"an input rule":         {refusal: fakeRefusal{rule: ruleBadPredicate}, cause: proof.CauseAgentInput, basis: "input:bad_predicate"},
		"a rule the map lacks":  {refusal: fakeRefusal{rule: "new_gate_rule"}, cause: proof.CausePolicy, basis: "gate:new_gate_rule"},
		"denied":                {approval: &pgdb.ApprovalRequest{Status: pgdb.ApprovalDenied}, cause: proof.CauseApproval, basis: "gate:approval_denied"},
		"left pending":          {approval: &pgdb.ApprovalRequest{Status: pgdb.ApprovalPending}, cause: proof.CauseApproval, basis: "gate:approval_expired"},
		"approved, then failed": {approval: &pgdb.ApprovalRequest{Status: pgdb.ApprovalApproved}, output: refused, cause: proof.CauseTargetUnreachable, basis: "signature:refused"},
		"timed out":             {refusal: fakeRefusal{failed: true, timedOut: true}, output: refused, cause: proof.CauseToolError, basis: "exec:timeout"},
		"missing binary":        {refusal: fakeRefusal{failed: true, exitCode: exit(127)}, cause: proof.CauseToolError, basis: "exec:exit:127"},
		"exited, said why":      {refusal: fakeRefusal{failed: true, exitCode: exit(2)}, output: refused, cause: proof.CauseTargetUnreachable, basis: "signature:refused"},
		"exited, silent":        {refusal: fakeRefusal{failed: true, exitCode: exit(2)}, cause: proof.CauseToolError, basis: "exec:exit:2"},
		"killed, silent":        {refusal: fakeRefusal{failed: true}, cause: proof.CauseToolError, basis: "exec:failed"},
		"nothing known":         {output: "[*] Exploit completed, but no session was created.", cause: proof.CauseUnexplained, basis: "signature:none"},
	} {
		got := attributeAttempt(context.Background(), exploitDeps{}, 1, c.refusal, c.approval, c.output)
		if got.cause != c.cause || got.basis != c.basis {
			t.Errorf("%s: %s %q, want %s %q", name, got.cause, got.basis, c.cause, c.basis)
		}
		if signature := got.basis == "signature:none" || got.basis == "signature:refused"; signature != (got.set != "") {
			t.Errorf("%s: signature set %q rides only on a signature's reading", name, got.set)
		}
	}
}
