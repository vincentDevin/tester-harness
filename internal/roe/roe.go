// Package roe holds a Rules of Engagement: what an engagement may test and
// how, drafted by the agent or the operator and signed by the operator.
package roe

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"tester-harness/internal/assets"
	"tester-harness/internal/attck"
	"tester-harness/internal/canonjson"
	"tester-harness/internal/intercept"
	"tester-harness/internal/opsecprofile"
	"tester-harness/internal/overtness"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/subject"
)

// SchemaVersion is the version of Document this build writes. It reads
// every version from 1; version 2 added the assets clause, version 3 the
// overtness clause.
const SchemaVersion = 3

// RulePriority is where a signed RoE's tool rules sit among the intercept
// rules: ahead of the built-in asks and global operator rules, behind the
// built-in denies.
const RulePriority = 15

// Document is the structured part of an RoE.
type Document struct {
	SchemaVersion int `json:"schema_version"`
	// Scope is what may be tested, a sandbox.Scope. Signing makes it the
	// engagement's scope.
	Scope json.RawMessage `json:"scope,omitempty"`
	// Tools become the engagement's intercept rules when the RoE is signed.
	Tools []ToolRule `json:"tools,omitempty"`
	// Opsec is the engagement's posture once signed; empty keeps the current one.
	Opsec string `json:"opsec,omitempty"`
	// Assets say what the assets in scope are worth; signing installs them as
	// the engagement's asset classes. Version 2.
	Assets []assets.Class `json:"assets,omitempty"`
	// Campaign is the ATT&CK techniques the engagement means to exercise;
	// signing installs them as its campaign. Version 2.
	Campaign []CampaignEntry `json:"campaign,omitempty"`
	// Exploits are the catalogue exploits the engagement may run, each with
	// an optional cap on its attempts. With the clause, an exploit not listed
	// is off-plan. Version 2.
	Exploits []ExploitPlan `json:"exploits,omitempty"`
	// PermittedDangerousClasses are explicit opt-ins for tools that require one.
	// An absent clause permits no classes. Version 2.
	PermittedDangerousClasses []string `json:"permitted_dangerous_classes,omitempty"`
	// Deviation is how far off this document the engagement may stray.
	// Absent asks the operator for every deviation, uncapped. Version 2.
	Deviation *DeviationPolicy `json:"deviation,omitempty"`
	// Approvals says who must approve the actions held for an operator.
	// Absent is any one operator, as before. Version 2.
	Approvals *ApprovalPolicy `json:"approvals,omitempty"`
	// Evidence is what is recorded beyond tool output. Recording traffic or
	// screens records client data, so the operator signs the choice. Absent
	// records neither. Version 2.
	Evidence *EvidencePolicy `json:"evidence,omitempty"`
	// Overtness is the target-facing overtness dial: named presets over
	// composable toggles. Absent is the deconflicted baseline. A below-baseline
	// result needs an explicit covert clause naming the client-side authorizer.
	// Version 3.
	Overtness *overtness.Policy `json:"overtness,omitempty"`
}

// EvidencePolicy is what an engagement records beyond tool output.
type EvidencePolicy struct {
	// HTTPCapture records each HTTP exchange the tools make with a target,
	// through the engagement's egress gateway.
	HTTPCapture bool `json:"http_capture,omitempty"`
	// Screenshots records screenshots of the web targets in scope.
	Screenshots bool `json:"screenshots,omitempty"`
}

// Dangerous classes a signed RoE may opt into via permitted_dangerous_classes.
const (
	// ClassResourceExhaustion permits tools that test resource-exhaustion defenses.
	ClassResourceExhaustion = "resource_exhaustion"
	// ClassRequestSmuggling permits tools that probe for HTTP/2 downgrade/desync.
	ClassRequestSmuggling = "request_smuggling"
)

// DangerousClasses lists every permitted_dangerous_classes value a tool may require.
var DangerousClasses = []string{ClassResourceExhaustion, ClassRequestSmuggling}

// What an approval policy covers.
const (
	ApprovalsHighRisk = "high_risk" // calls to high-risk tools
	ApprovalsAll      = "all"       // every held call
)

// ApprovalPolicy is separation of duties for held actions: the operator who
// signed these rules may not approve what they cover, and quorum distinct
// operators must.
type ApprovalPolicy struct {
	SeparationOfDuties bool   `json:"separation_of_duties,omitempty"`
	Quorum             int    `json:"quorum,omitempty"`
	AppliesTo          string `json:"applies_to,omitempty"`
}

// Required is how many distinct operators must approve: 1 unless the
// quorum says more.
func (p ApprovalPolicy) Required() int { return max(p.Quorum, 1) }

// Covers reports whether a held call to tool falls under the policy.
func (p ApprovalPolicy) Covers(tool string) bool {
	return p.AppliesTo == ApprovalsAll || sandbox.IsHighRiskTool(tool)
}

// Strict reports whether the policy asks more than any one operator's word.
func (p ApprovalPolicy) Strict() bool { return p.SeparationOfDuties || p.Required() > 1 }

// Deviation categories: what an approved action strayed from.
const (
	DeviationTool    = "tool"    // a command no rule decided
	DeviationExploit = "exploit" // an exploit off the plan
)

// Deviation modes for a category.
const (
	DeviationAsk  = "ask"
	DeviationDeny = "deny"
)

// DeviationPolicy says, per category, whether an off-script action is held
// for the operator (ask) or refused (deny), and how many may be approved
// under this version: 0 is no cap.
type DeviationPolicy struct {
	Tools       string `json:"tools,omitempty"`
	Exploits    string `json:"exploits,omitempty"`
	MaxApproved int    `json:"max_approved,omitempty"`
}

// Mode is the policy for a category; ask unless it says deny.
func (p DeviationPolicy) Mode(category string) string {
	m := p.Tools
	if category == DeviationExploit {
		m = p.Exploits
	}
	if m == DeviationDeny {
		return DeviationDeny
	}
	return DeviationAsk
}

// DeviationPolicy is the document's policy, or the default.
func (d Document) DeviationPolicy() DeviationPolicy {
	if d.Deviation == nil {
		return DeviationPolicy{}
	}
	return *d.Deviation
}

// ExploitPlan is one catalogue exploit the engagement may run.
type ExploitPlan struct {
	// Technique is the catalogue module path, as run_exploit takes it.
	Technique string `json:"technique"`
	// MaxAttempts caps its executed attempts across the engagement; absent
	// is no cap.
	MaxAttempts *int   `json:"max_attempts,omitempty"`
	Rationale   string `json:"rationale,omitempty"`
}

// CampaignEntry is one planned ATT&CK technique and why.
type CampaignEntry struct {
	Technique string `json:"technique"`
	Rationale string `json:"rationale,omitempty"`
}

// ToolRule is an allow, ask or deny rule for the engagement's tool calls.
type ToolRule struct {
	MatchType intercept.MatchType `json:"match_type"`
	Pattern   string              `json:"pattern"`
	Action    intercept.Action    `json:"action"`
	Reason    string              `json:"reason,omitempty"`
}

// ErrInvalid wraps every reason a document cannot be stored or signed.
var ErrInvalid = errors.New("invalid rules of engagement")

const (
	maxDocument   = 256 << 10
	MaxNarrative  = 64 << 10
	maxTools      = 200
	maxAssets     = 200
	maxCampaign   = 200
	maxExploits   = 200
	maxRuleName   = 200
	ruleNameTrail = "…"
)

// Parse decodes and validates a document. Unknown fields are refused, so a
// misspelt key is an error rather than a silently missing clause. An empty
// input is an empty document.
func Parse(raw []byte) (Document, error) {
	d := Document{SchemaVersion: SchemaVersion}
	if len(bytes.TrimSpace(raw)) == 0 {
		return d, nil
	}
	if len(raw) > maxDocument {
		return Document{}, invalid("the document is larger than %d bytes", maxDocument)
	}
	if err := strictDecode(raw, &d); err != nil {
		return Document{}, invalid("not an RoE document: %v", err)
	}
	if d.SchemaVersion == 0 {
		d.SchemaVersion = SchemaVersion
	}
	if d.SchemaVersion < 1 || d.SchemaVersion > SchemaVersion {
		return Document{}, invalid("schema_version %d is not supported (this build reads 1 to %d)", d.SchemaVersion, SchemaVersion)
	}
	if d.SchemaVersion < 2 && (len(d.Assets) > 0 || len(d.Campaign) > 0 || len(d.Exploits) > 0 || d.Deviation != nil || d.Approvals != nil || d.Evidence != nil) {
		return Document{}, invalid("the assets, campaign, exploits, deviation, approvals and evidence clauses need schema_version 2")
	}
	if d.SchemaVersion < 3 && d.Overtness != nil {
		return Document{}, invalid("the overtness clause needs schema_version 3")
	}
	return d, d.Validate()
}

// Validate checks every clause of d.
func (d Document) Validate() error {
	scope, err := d.ParsedScope()
	if err != nil {
		return err
	}
	if len(d.Tools) > maxTools {
		return invalid("at most %d tool rules", maxTools)
	}
	for i, t := range d.Tools {
		r := intercept.Rule{Name: "rule", Priority: RulePriority, MatchType: t.MatchType, Pattern: t.Pattern, Action: t.Action, Reason: t.Reason}
		if err := r.Validate(); err != nil {
			return invalid("tools[%d]: %v", i, err)
		}
	}
	if d.Opsec != "" {
		if _, ok := opsecprofile.PostureFor(d.Opsec); !ok {
			return invalid("opsec %q is not a known posture", d.Opsec)
		}
	}
	if err := d.validateCampaign(); err != nil {
		return err
	}
	if err := d.validateExploits(); err != nil {
		return err
	}
	for i, class := range d.PermittedDangerousClasses {
		if d.SchemaVersion < 2 {
			return invalid("the permitted_dangerous_classes clause needs schema_version 2")
		}
		if !slices.Contains(DangerousClasses, class) {
			return invalid("permitted_dangerous_classes[%d]: unknown class %q", i, class)
		}
		if slices.Contains(d.PermittedDangerousClasses[:i], class) {
			return invalid("permitted_dangerous_classes[%d]: duplicate class %q", i, class)
		}
	}
	if p := d.Deviation; p != nil {
		for name, m := range map[string]string{"tools": p.Tools, "exploits": p.Exploits} {
			if m != "" && m != DeviationAsk && m != DeviationDeny {
				return invalid("deviation.%s must be ask or deny, got %q", name, m)
			}
		}
		if p.MaxApproved < 0 {
			return invalid("deviation.max_approved must be 0 (no cap) or more")
		}
	}
	if p := d.Approvals; p != nil {
		if p.Quorum < 0 || p.Quorum > 3 {
			return invalid("approvals.quorum must be 1 to 3")
		}
		if p.AppliesTo != "" && p.AppliesTo != ApprovalsHighRisk && p.AppliesTo != ApprovalsAll {
			return invalid("approvals.applies_to must be high_risk or all, got %q", p.AppliesTo)
		}
	}
	if d.Overtness != nil {
		if d.SchemaVersion < 3 {
			return invalid("the overtness clause needs schema_version 3")
		}
		if _, err := overtness.Resolve(d.Overtness); err != nil {
			return invalid("overtness: %v", err)
		}
	}
	return d.validateAssets(scope)
}

// validateCampaign refuses an unknown or malformed ATT&CK technique id.
func (d Document) validateCampaign() error {
	if len(d.Campaign) > maxCampaign {
		return invalid("at most %d campaign techniques", maxCampaign)
	}
	for i, c := range d.Campaign {
		id, err := attck.Validate(c.Technique)
		if err != nil {
			return invalid("campaign[%d]: %v", i, err)
		}
		if id == "" {
			return invalid("campaign[%d]: no technique given", i)
		}
	}
	return nil
}

// validateExploits checks the plan's shape. Whether each module is in the
// catalogue is checked when the RoE is signed: a draft may name one before
// the catalogue is loaded.
func (d Document) validateExploits() error {
	if len(d.Exploits) > maxExploits {
		return invalid("at most %d planned exploits", maxExploits)
	}
	seen := make(map[string]bool, len(d.Exploits))
	for i, e := range d.Exploits {
		t := strings.TrimSpace(e.Technique)
		switch {
		case t == "":
			return invalid("exploits[%d]: no technique given", i)
		case seen[t]:
			return invalid("exploits[%d]: %s is planned twice", i, t)
		case e.MaxAttempts != nil && *e.MaxAttempts < 1:
			return invalid("exploits[%d]: max_attempts must be 1 or more, or absent for no cap", i)
		}
		seen[t] = true
	}
	return nil
}

// PlannedExploit is the plan for technique, if the document lists it.
func (d Document) PlannedExploit(technique string) (ExploitPlan, bool) {
	t := strings.TrimSpace(technique)
	for _, e := range d.Exploits {
		if strings.TrimSpace(e.Technique) == t {
			return e, true
		}
	}
	return ExploitPlan{}, false
}

// PlannedCampaign is the campaign with each technique id as attck
// normalizes it, each once.
func (d Document) PlannedCampaign() []CampaignEntry {
	out := make([]CampaignEntry, 0, len(d.Campaign))
	seen := make(map[string]bool, len(d.Campaign))
	for _, c := range d.Campaign {
		id := attck.Normalize(c.Technique)
		if seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, CampaignEntry{Technique: id, Rationale: strings.TrimSpace(c.Rationale)})
	}
	return out
}

// validateAssets checks each class and, once the scope names targets, that
// it matches nothing outside them.
func (d Document) validateAssets(scope sandbox.Scope) error {
	if len(d.Assets) > maxAssets {
		return invalid("at most %d asset classes", maxAssets)
	}
	for i, c := range d.Assets {
		if err := c.Validate(); err != nil {
			return invalid("assets[%d]: %v", i, err)
		}
		if scope.IsEmpty() {
			continue
		}
		if e := outsideScope(c.Match, scope); e != "" {
			return invalid("assets[%d]: %s is outside the RoE scope", i, e)
		}
	}
	return nil
}

// outsideScope is the first selector entry the scope's allow-list does not
// cover; "" when it covers them all.
func outsideScope(m sandbox.Targets, scope sandbox.Scope) string {
	outer := sandbox.TargetScope{CIDRs: scope.CIDRs, Hostnames: scope.Hostnames, URLGlobs: scope.URLGlobs}
	inside := func(s sandbox.Scope) bool { return s.Within(outer) == nil }
	for _, e := range m.CIDRs {
		if !inside(sandbox.Scope{CIDRs: []string{e}}) {
			return e
		}
	}
	for _, e := range m.Hostnames {
		if !inside(sandbox.Scope{Hostnames: []string{e}}) {
			return e
		}
	}
	for _, e := range m.URLGlobs {
		if !inside(sandbox.Scope{URLGlobs: []string{e}}) {
			return e
		}
	}
	return ""
}

// EffectiveOvertness resolves the document's overtness clause; an absent
// clause is the deconflicted baseline.
func (d Document) EffectiveOvertness() (overtness.Resolved, error) {
	return overtness.Resolve(d.Overtness)
}

// ParsedScope decodes the scope clause; an absent scope is empty.
func (d Document) ParsedScope() (sandbox.Scope, error) {
	var s sandbox.Scope
	if len(d.Scope) == 0 || string(d.Scope) == "null" {
		return s, nil
	}
	if err := strictDecode(d.Scope, &s); err != nil {
		return sandbox.Scope{}, invalid("scope: %v", err)
	}
	if err := s.ValidateDNSPins(); err != nil {
		return sandbox.Scope{}, invalid("scope: %v", err)
	}
	if err := sandbox.ValidateTenants(s.Tenants); err != nil {
		return sandbox.Scope{}, invalid("scope: %v", err)
	}
	if err := s.ValidateBoundaries(); err != nil {
		return sandbox.Scope{}, invalid("scope: %v", err)
	}
	return s, nil
}

// ReadyToSign reports why d cannot be signed yet: it must say what may be
// tested.
func (d Document) ReadyToSign() error {
	s, err := d.ParsedScope()
	if err != nil {
		return err
	}
	if s.IsEmpty() {
		return invalid("the scope names no targets; list the cidrs, hostnames or url_globs that may be tested before signing")
	}
	return nil
}

// CreatedBy marks the intercept rules a signed RoE installed.
func CreatedBy(roeID int64) string { return "roe:" + strconv.FormatInt(roeID, 10) }

// Rules returns the intercept rules signing RoE roeID (version) installs for
// its engagement.
func (d Document) Rules(engagementID, roeID int64, version int) []intercept.Rule {
	out := make([]intercept.Rule, 0, len(d.Tools))
	for i, t := range d.Tools {
		name := fmt.Sprintf("RoE v%d rule %d: %s %s", version, i+1, t.Action, t.Pattern)
		if len(name) > maxRuleName {
			name = name[:maxRuleName-len(ruleNameTrail)] + ruleNameTrail
		}
		eng := engagementID
		out = append(out, intercept.Rule{
			Name: name, Enabled: true, Priority: RulePriority, EngagementID: &eng,
			MatchType: t.MatchType, Pattern: t.Pattern, Action: t.Action, Reason: t.Reason,
			CreatedBy: CreatedBy(roeID),
		})
	}
	return out
}

// Canonical returns raw as canonical JSON (see internal/canonjson), wrapping a
// malformed input as ErrInvalid for RoE callers.
func Canonical(raw []byte) ([]byte, error) {
	out, err := canonjson.Canonical(raw)
	if err != nil {
		return nil, invalid("%v", err)
	}
	return out, nil
}

// ContentHash is the hex SHA-256 of the canonical JSON of
// {"document":…,"engagement_id":…,"narrative":…,"version":…}. Anyone holding
// the signed RoE can recompute it.
func ContentHash(engagementID int64, version int, document []byte, narrative string) (string, error) {
	hash, err := subject.ContentHash(engagementID, version, document, narrative)
	if err != nil {
		return "", invalid("%v", err)
	}
	return hash, nil
}

func strictDecode(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("trailing data after the JSON value")
	}
	return nil
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}
