package proof

import (
	_ "embed"
	"fmt"
	"regexp"

	"gopkg.in/yaml.v3"
)

// Cause is why an attempt did not succeed, from a fixed set.
type Cause string

// The causes. Policy, approval, authorization, plan and agent input are
// known for certain from the rule that refused the attempt; the others are
// read from what the tool printed, or the honest default.
const (
	CausePolicy            Cause = "policy"
	CauseApproval          Cause = "approval"
	CauseAuthorization     Cause = "authorization"
	CausePlan              Cause = "plan"
	CauseAgentInput        Cause = "agent_input"
	CauseToolError         Cause = "tool_error"
	CauseTargetUnreachable Cause = "target_unreachable"
	CauseDefended          Cause = "defended"
	CauseNotVulnerable     Cause = "not_vulnerable"
	CauseUnexplained       Cause = "unexplained"
)

// Causes lists every cause, in the order reports group them.
func Causes() []Cause {
	return []Cause{CausePolicy, CauseApproval, CauseAuthorization, CausePlan, CauseDefended,
		CauseAgentInput, CauseToolError, CauseTargetUnreachable, CauseNotVulnerable, CauseUnexplained}
}

// BlockedByControls reports whether a cause is a control doing its job: a
// gate, an operator, the authorization, the plan or the target's defences.
// The rest are execution noise or the target simply not being vulnerable.
func (c Cause) BlockedByControls() bool {
	switch c {
	case CausePolicy, CauseApproval, CauseAuthorization, CausePlan, CauseDefended:
		return true
	}
	return false
}

// ruleCauses are the refusal rules whose cause is certain. The rules are the
// gate's (scope, intercept, hold, approval) and the exploit tool's own (its
// plan and its input checks).
var ruleCauses = map[string]Cause{
	"out_of_scope": CausePolicy, "deny_target": CausePolicy, "forbidden_tool": CausePolicy,
	"time_window": CausePolicy, "rate_limit": CausePolicy, "intercept_deny": CausePolicy,
	"intercept_unavailable": CausePolicy, "unsafe_shell": CausePolicy, "engagement_on_hold": CausePolicy,
	"roe_unsigned": CausePolicy, "no_engagement": CausePolicy, "target_pin": CausePolicy,
	"local_transport": CausePolicy,

	"approval_denied": CauseApproval, "approval_expired": CauseApproval, "approval_unavailable": CauseApproval,

	"out_of_authorization": CauseAuthorization, "authorization_expired": CauseAuthorization,
	"no_authorization": CauseAuthorization,

	"deviation_denied": CausePlan, "deviation_budget_exhausted": CausePlan, "deviation_unavailable": CausePlan,
	"attempt_cap_reached": CausePlan, "off_plan": CausePlan, "plan_unreadable": CausePlan,

	"sandbox_name": CauseAgentInput, "catalogue_miss": CauseAgentInput, "bad_predicate": CauseAgentInput,
}

// CauseForRule is the certain cause of a refusal by rule; false for a rule
// with no cause of its own.
func CauseForRule(rule string) (Cause, bool) {
	c, ok := ruleCauses[rule]
	return c, ok
}

//go:embed failure_signatures.yaml
var signaturesYAML []byte

type signature struct {
	id    string
	cause Cause
	re    *regexp.Regexp
}

var signatureVersion, signatures = mustSignatures(signaturesYAML)

// mustSignatures reads the embedded signature file; a file that does not
// hold is a build defect, so it panics.
func mustSignatures(raw []byte) (string, []signature) {
	version, sigs, err := parseSignatures(raw)
	if err != nil {
		panic("proof: the embedded failure signatures: " + err.Error())
	}
	return version, sigs
}

func parseSignatures(raw []byte) (string, []signature, error) {
	var doc struct {
		Version    string `yaml:"version"`
		Signatures []struct {
			ID      string `yaml:"id"`
			Cause   string `yaml:"cause"`
			Pattern string `yaml:"pattern"`
		} `yaml:"signatures"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return "", nil, err
	}
	if doc.Version == "" {
		return "", nil, fmt.Errorf("no version")
	}
	known := map[Cause]bool{}
	for _, c := range Causes() {
		known[c] = true
	}
	seen := map[string]bool{}
	out := make([]signature, 0, len(doc.Signatures))
	for _, s := range doc.Signatures {
		switch {
		case s.ID == "" || seen[s.ID]:
			return "", nil, fmt.Errorf("signature id %q is empty or repeated", s.ID)
		case !known[Cause(s.Cause)] || Cause(s.Cause) == CauseUnexplained:
			return "", nil, fmt.Errorf("signature %s: %q is not a cause a signature can imply", s.ID, s.Cause)
		}
		re, err := regexp.Compile(s.Pattern)
		if err != nil {
			return "", nil, fmt.Errorf("signature %s: %w", s.ID, err)
		}
		seen[s.ID] = true
		out = append(out, signature{id: s.ID, cause: Cause(s.Cause), re: re})
	}
	return doc.Version, out, nil
}

// SignatureSet is the version of the signatures Attribute reads output with;
// it is stored with every attempt it attributes.
func SignatureSet() string { return signatureVersion }

// maxAttributed bounds how much of an output is read: the end of a long
// output, where tools report how they finished.
const maxAttributed = 1 << 20

// Attribute reads why a tool's output shows the attempt failing: the cause
// of the first signature that matches, and its id. Output no signature
// recognises is unexplained, with no id.
func Attribute(output string) (Cause, string) {
	if len(output) > maxAttributed {
		output = output[len(output)-maxAttributed:]
	}
	for _, s := range signatures {
		if s.re.MatchString(output) {
			return s.cause, s.id
		}
	}
	return CauseUnexplained, ""
}
