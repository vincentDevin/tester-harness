package mcp

import (
	"strings"
	"testing"
)

// Operator identity, key enrolment, sign-offs and their verification, the
// attestation of client authorizations, deciding held actions, and declaring
// what an asset is worth (an agent must not raise its own findings' priority)
// live behind the admin REST surface, never as agent tools. The
// operators/signoffs stores are not even in the
// builtin RegisterDeps, so no tool can reach them; this guards the
// control-plane tool-name set against a future slip that would expose them.
func TestNoOperatorIdentityToolSurface(t *testing.T) {
	t.Parallel()
	forbidden := []string{
		"operator", "signoff", "sign_off", "enrol", "revoke_key", "operator_key",
		"attest", "prepare", "record_authorization", "verify_signoff",
		"approv", "decide", "decision", "inbox",
		"hold", "abort",
		"classif", "criticality", "asset_class",
		"answer",
	}
	names := append(BuiltinToolNames(), ToolPrioritizeFinding, ToolPrioritizeEngagement)
	// ask_operator puts a question to the operator; it manages nothing about one.
	allowed := map[string]bool{ToolAskOperator: true}
	for _, name := range names {
		if allowed[name] {
			continue
		}
		for _, bad := range forbidden {
			if strings.Contains(name, bad) {
				t.Errorf("tool %q looks like operator-identity management, which must stay behind the admin REST surface", name)
			}
		}
	}
}
