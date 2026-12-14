// Package accountability defines the harness's immutable accountability floor:
// the properties every engagement runs under and that no configuration can
// switch off. It also holds the no-anti-forensics prohibition enforced at the
// execution gate.
package accountability

import (
	"fmt"
	"slices"
)

// The floor components. Each is enforced in code; none has a configuration
// path that disables it.
const (
	ComponentSignedRoE       = "signed_roe"
	ComponentAuthorization   = "client_authorization"
	ComponentOperator        = "operator_identity"
	ComponentAuditChain      = "activity_chain"
	ComponentAttribution     = "agent_attribution"
	ComponentOfflineExport   = "offline_export"
	ComponentNoAntiForensics = "no_anti_forensics"
)

// Component is one immutable element of the accountability floor, with the
// code and tests that enforce it for the console to show.
type Component struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Description  string `json:"description"`
	Enforced     bool   `json:"enforced"`
	Configurable bool   `json:"configurable"`
	Code         string `json:"code"`
	Tests        string `json:"tests"`
}

// Report is the floor's state: immutable, enforced, and its components.
type Report struct {
	Immutable  bool        `json:"immutable"`
	Enforced   bool        `json:"enforced"`
	Components []Component `json:"components"`
}

// The floor is fixed at build time. Nothing in this package reads the
// environment or a config file: there is no path that turns a component off.
var components = []Component{
	{
		ID: ComponentSignedRoE, Name: "Signed Rules of Engagement",
		Description: "An engagement starts planned; nothing that reaches a target runs until an operator signs its RoE.",
		Enforced:    true, Configurable: false,
		Code:  "internal/builtin/engagement_tools.go; internal/execgate/require_engagement.go; internal/serve/serve.go",
		Tests: "TestAccountabilityFloorIsImmutableAndWired; TestPlannedEngagementGate; TestRoEFromPlanToSignOff",
	},
	{
		ID: ComponentAuthorization, Name: "Client authorization",
		Description: "An engagement cites an operator-attested client authorization with a machine-checked structured scope.",
		Enforced:    true, Configurable: false,
		Code:  "internal/builtin/engagement_tools.go; internal/database/postgres/authorization_fit.go; internal/serve/serve.go",
		Tests: "TestAccountabilityFloorIsImmutableAndWired; TestAttachRefusesAnAuthorizationTheScopeReachesOutside; TestAuthorizationScopeOnUpload",
	},
	{
		ID: ComponentOperator, Name: "Operator identity",
		Description: "Sign-offs are signatures by enrolled operator keys; typed attestations cannot put an RoE, authorization or decision in force.",
		Enforced:    true, Configurable: false,
		Code:  "internal/signoff/signoff.go; internal/httpapi/roe.go; internal/serve/serve.go",
		Tests: "TestAccountabilityFloorIsImmutableAndWired; TestRoESignRefusals; TestApprovalSeparatedDuties",
	},
	{
		ID: ComponentAuditChain, Name: "Hash-chained activity log",
		Description: "Every action is admitted to the tamper-evident activity chain before it runs; no record, no run.",
		Enforced:    true, Configurable: false,
		Code:  "internal/database/postgres/audit_chain.go; internal/serve/rejections.go; internal/mcp/server.go",
		Tests: "TestAdmissionIsWrittenBeforeTheCallRuns; TestChainSealsAndVerifies; TestSealedActivityCannotBeRewrittenByDeletes",
	},
	{
		ID: ComponentAttribution, Name: "Agent attribution",
		Description: "Every agent acts under its own client key, with its declared model and prompt version; the shared admin token cannot act as an agent.",
		Enforced:    true, Configurable: false,
		Code:  "cmd/harness/main.go; internal/mcp/connection.go; internal/database/postgres/api_keys.go; internal/serve/serve.go",
		Tests: "TestAccountabilityFloorIsImmutableAndWired; TestInboundAuthRequiresClientKey; TestSessionsRecordTheirClientKey",
	},
	{
		ID: ComponentOfflineExport, Name: "Offline-verifiable export",
		Description: "An engagement exports as a signed, versioned audit bundle that harness-verify checks offline.",
		Enforced:    true, Configurable: false,
		Code:  "internal/auditbundle; internal/auditverify; cmd/harness-verify; internal/serve/serve.go",
		Tests: "TestSameInputSameBytes; TestCleanBundlePasses; TestHonestBundle",
	},
	{
		ID: ComponentNoAntiForensics, Name: "No anti-forensics",
		Description: "The harness never erases or tampers with its own record or a target's records; minimizing the footprint never includes wiping it.",
		Enforced:    true, Configurable: false,
		Code:  "internal/accountability/antiforensics.go; internal/execgate/antiforensics.go",
		Tests: "TestAntiForensicsIsAlwaysRefused; TestAntiForensicsMatcher",
	},
}

// Components returns a copy of the floor components.
func Components() []Component { return slices.Clone(components) }

// Current reports the floor's state.
func Current() Report {
	out := Report{Immutable: true, Components: Components()}
	out.Enforced = verify(out.Components) == nil
	return out
}

// Settings are the enforcement settings every harness instance runs under and
// records at start. The keys match the historical instance_started payload so
// existing logs and bundles stay readable; every value is fixed to true.
func Settings() map[string]bool {
	return map[string]bool{
		"require_engagement":         true,
		"require_authorization":      true,
		"require_roe":                true,
		"require_operator_signature": true,
		"require_client_key":         true,
	}
}

// Verify refuses a component set that is not fully enforced and immutable.
func Verify() error { return verify(components) }

func verify(cs []Component) error {
	if len(cs) == 0 {
		return fmt.Errorf("accountability floor: no components are wired")
	}
	seen := map[string]bool{}
	for _, c := range cs {
		if c.ID == "" {
			return fmt.Errorf("accountability floor: component without an id")
		}
		if seen[c.ID] {
			return fmt.Errorf("accountability floor: duplicate component %q", c.ID)
		}
		seen[c.ID] = true
		if !c.Enforced {
			return fmt.Errorf("accountability floor: component %q is not enforced", c.ID)
		}
		if c.Configurable {
			return fmt.Errorf("accountability floor: component %q is configurable", c.ID)
		}
	}
	return nil
}
