// Package scenario is a golden-engagement harness: it drives a scripted
// engagement through the real production path — argv construction, the
// rules-of-engagement and approval gates, redaction, tool-run recording,
// evidence storage and finding linkage — and stubs at exactly one place, the
// tool process, which is replaced by a generated script that records its argv
// and prints canned output. Running end to end with no Docker, network or
// model makes it deterministic, so byte-comparing two rendered reports is a
// meaningful regression check. The approval queue is not stubbed: scenarios
// drive the real Postgres-backed store through a scripted operator, because the
// queue-blocks-until-answered behaviour is itself under test. A Scenario is
// plain JSON-serializable data; the caller supplies a Wiring for the
// evidence-observer and finding-linking hooks assembled in internal/app (which
// this package must not import).
package scenario

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"tester-harness/internal/sandbox"
)

// Scenario is one scripted engagement, start to rendered report.
//
// Scenarios are plain data so they can live in testdata as JSON and be added
// without writing Go. The second job of this harness is to be the demo script,
// and a demo nobody can extend is a demo that rots.
type Scenario struct {
	// Name identifies the scenario in test output and in the golden file name.
	Name string `json:"name"`
	// Description says what the scenario is meant to demonstrate. Not asserted;
	// it exists so a failing scenario explains its own intent to whoever is
	// reading the diff a year from now.
	Description string `json:"description,omitempty"`

	Engagement EngagementSpec `json:"engagement"`
	// SandboxScope is the per-sandbox rules of engagement of the connection this
	// scenario's tools run through (F3). When set, the harness puts it on the run
	// context as a sandbox.Config.Scope, so the effective authorization every gate
	// enforces is engagement ∩ sandbox — the same intersection production computes
	// in ScopeFromContext. A pointer so "no sandbox scope" (the pre-F3 shape,
	// every existing scenario) is distinct from "an empty sandbox scope" (which
	// fails closed). Omitted = the shared local sandbox, behaves as before F3.
	SandboxScope *sandbox.Scope `json:"sandbox_scope,omitempty"`
	// SandboxZone is the operator-declared vantage of the sandbox connection this
	// scenario runs through (F3). When set it rides on the run context's
	// sandbox.Config.Zone and is denormalized onto exploit_attempts.vantage, so a
	// scenario can assert the vantage round-trip the differential run depends on.
	SandboxZone string `json:"sandbox_zone,omitempty"`
	// Tools declares the parameter schema of the fixture tools this scenario
	// calls. Optional: a tool with no spec gets a permissive single-argument
	// fixture.
	//
	// Declaring a real schema is what makes the Argv assertion worth having.
	// buildCommandArgs does substantial work — flags, positionals, combined
	// flag=value, templates, repeated flags, defaults, type coercion — and a
	// scenario that skips it asserts only that a string survived a round trip.
	// With a schema, the harness pins the exact vector we hand a tool, which
	// for an exploitation tool is the difference between a scan and an
	// incident.
	Tools []ToolSpec `json:"tools,omitempty"`
	// Catalogue seeds the C1 exploit catalogue. Scenarios that exercise C2 need
	// it, because run_exploit refuses any technique that does not resolve to a
	// catalogue row — that refusal is the anti-hallucination guard, so a
	// scenario must be able to supply both a real entry and, by omission, an
	// invented one.
	Catalogue []CatalogueSpec `json:"catalogue,omitempty"`
	// Campaign is the D4 coverage denominator: the ATT&CK techniques this
	// engagement declares it is measuring itself against. Optional — a scenario
	// that omits it gets an empty grid, which is the correct rendering of "no
	// denominator was chosen" rather than a fallback to all 858 techniques.
	Campaign []string `json:"campaign,omitempty"`
	Steps    []Step   `json:"steps"`
}

// CatalogueSpec is one exploit-catalogue row for a scenario to seed.
type CatalogueSpec struct {
	Module        string   `json:"module"`
	Name          string   `json:"name,omitempty"`
	Rank          int      `json:"rank,omitempty"`
	Platform      string   `json:"platform,omitempty"`
	SupportsCheck bool     `json:"supports_check,omitempty"`
	PostAuth      bool     `json:"post_auth,omitempty"`
	CVEs          []string `json:"cves,omitempty"`
	ATTCK         []string `json:"attck_technique_ids,omitempty"`
	Ports         []int    `json:"ports,omitempty"`
	// SessionTypes drive C3's default success predicate: a module recorded as
	// yielding sessions is checked for one.
	SessionTypes []string `json:"session_types,omitempty"`
}

// ToolSpec declares one fixture tool's shape.
type ToolSpec struct {
	Name   string      `json:"name"`
	Params []ParamSpec `json:"params,omitempty"`
	// AllowedExitCodes mirrors the real catalog field: some tools return
	// non-zero on success, and a scenario that stubs such a tool needs to say
	// so or the run is recorded as a failure.
	AllowedExitCodes []int `json:"allowed_exit_codes,omitempty"`
}

// ParamSpec is a scenario-file view of config.ParameterConfig.
//
// A separate type rather than embedding the config struct directly: that one is
// YAML-tagged, so decoding it from a JSON scenario would mean writing Go field
// names in the file. This keeps scenario files readable and stops a change to
// the config schema from silently changing the scenario file format.
type ParamSpec struct {
	Name      string `json:"name"`
	Type      string `json:"type,omitempty"`
	Flag      string `json:"flag,omitempty"`
	Format    string `json:"format,omitempty"`
	Position  *int   `json:"position,omitempty"`
	Template  string `json:"template,omitempty"`
	Delimiter string `json:"delimiter,omitempty"`
	Default   any    `json:"default,omitempty"`
	Required  bool   `json:"required,omitempty"`
	// Sensitive marks a parameter that carries a secret. Scenarios use it to
	// assert the redaction claim end to end: a marked value must not appear in
	// tool_runs.args, in the approval prompt, or in the evidence blob on disk.
	Sensitive bool `json:"sensitive,omitempty"`
}

// EngagementSpec is the engagement a scenario runs inside, including the rules
// of engagement it is bound by.
type EngagementSpec struct {
	Name   string `json:"name"`
	Target string `json:"target"`
	RoleID string `json:"role_id,omitempty"`
	// Scope is the full B2 policy: allow-list, deny carve-outs, windows, rate
	// limits, forbidden tools, approval rules and dry-run. Carried verbatim so
	// a scenario can exercise any clause without the harness growing a knob per
	// clause.
	Scope sandbox.Scope `json:"scope"`

	// Authorization is the B4 record covering this engagement. Nil means the
	// engagement cites none, which is itself a scenario worth writing: C2
	// refuses to execute without one.
	Authorization *AuthorizationSpec `json:"authorization,omitempty"`

	// RoE, when set, starts the engagement planned and puts these Rules of
	// Engagement in force before the first step, through the production
	// sign-off path.
	RoE *RoESpec `json:"roe,omitempty"`
}

// RoESpec drafts Rules of Engagement and signs them.
type RoESpec struct {
	Document  json.RawMessage `json:"document"`
	Narrative string          `json:"narrative,omitempty"`
	// Operator is the signing operator's handle.
	Operator string `json:"operator"`
	// Signed signs the prepared statement with an enrolled operator key and
	// requires a signature; false is the legacy attested sign-off.
	Signed bool `json:"signed,omitempty"`
}

// AuthorizationSpec creates a signed client authorization for the engagement.
//
// Validity is expressed as offsets from the moment the scenario runs rather
// than as absolute dates, so a scenario asserting "the authorization has
// expired" keeps meaning that next year instead of quietly becoming "the
// authorization is valid" or vice versa.
type AuthorizationSpec struct {
	Title      string `json:"title,omitempty"`
	ClientName string `json:"client_name,omitempty"`
	// ValidFromOffset / ValidUntilOffset are Go durations, e.g. "-24h", "72h".
	// Empty means unbounded on that side.
	ValidFromOffset  string `json:"valid_from_offset,omitempty"`
	ValidUntilOffset string `json:"valid_until_offset,omitempty"`
	// Attested records that a named human vouched for the document. An
	// unattested authorization does not cover anything — B4's rule, and a
	// scenario can assert it by setting this false.
	Attested bool `json:"attested,omitempty"`
}

// Window resolves the offsets against now.
func (a AuthorizationSpec) Window(now time.Time) (from, until *time.Time, err error) {
	if s := strings.TrimSpace(a.ValidFromOffset); s != "" {
		d, perr := time.ParseDuration(s)
		if perr != nil {
			return nil, nil, fmt.Errorf("valid_from_offset %q: %w", s, perr)
		}
		t := now.Add(d)
		from = &t
	}
	if s := strings.TrimSpace(a.ValidUntilOffset); s != "" {
		d, perr := time.ParseDuration(s)
		if perr != nil {
			return nil, nil, fmt.Errorf("valid_until_offset %q: %w", s, perr)
		}
		t := now.Add(d)
		until = &t
	}
	return from, until, nil
}

// StepKind distinguishes the two things a scenario step can do.
type StepKind string

const (
	// StepTool runs a catalog tool through the executor — the path that builds
	// argv, evaluates the policy, and produces evidence.
	StepTool StepKind = "tool"
	// StepBuiltin calls one of the production built-in tools by name —
	// record_vulnerability (which owns A3's automatic evidence linking),
	// record_scope_coverage, and whatever the scenario harness adds next.
	//
	// Scenarios never write a finding or a coverage row directly. Doing so
	// would re-create the exact bypass this harness exists to close: the
	// interesting behaviour lives in the handler, not in the table.
	StepBuiltin StepKind = "builtin"
)

// Step is one action in a scenario.
type Step struct {
	// Kind defaults to StepTool when empty, because tool steps are the common
	// case and requiring the field on every one of them is noise.
	Kind StepKind `json:"kind,omitempty"`
	// Tool is the tool name — a catalog tool for StepTool, a built-in tool
	// name for StepBuiltin.
	Tool string `json:"tool,omitempty"`
	// Args are the tool arguments as the agent would pass them.
	Args map[string]any `json:"args,omitempty"`

	// DispatchesTool names the catalog tool a BUILTIN step ultimately causes to
	// run, e.g. run_exploit dispatching metasploit.
	//
	// Explicit rather than inferred: without it the harness cannot tell whether
	// a tool process was supposed to start, so neither fixture generation nor
	// the "nothing ran that the scenario did not sanction" assertion would
	// work for gated tools — and that assertion is the most important negative
	// result the harness produces.
	DispatchesTool string `json:"dispatches_tool,omitempty"`

	// Stub declares what the fake tool process emits. Required for a step whose
	// expected outcome is that a tool actually runs; ignored otherwise.
	Stub Stub `json:"stub,omitzero"`

	// Expect is what the scenario asserts about this step.
	Expect Expect `json:"expect,omitzero"`
}

// Stub is the canned behaviour of one tool invocation.
type Stub struct {
	// Output is written to stdout by the generated script. The executor uses
	// CombinedOutput, so there is one merged stream; Stderr exists for
	// scenarios that need the tool to complain.
	Output string `json:"output,omitempty"`
	Stderr string `json:"stderr,omitempty"`
	// ExitCode is the script's exit status. Non-zero drives the failed-run path,
	// which is evidence too: "this exploit did not work against this host" is a
	// finding-shaped fact.
	ExitCode int `json:"exit_code,omitempty"`
}

// ApprovalAnswer is what the scripted operator does with a held request.
type ApprovalAnswer string

const (
	// ApprovalNone means the step is not expected to be gated at all. If it is
	// gated anyway, the scenario fails — an action that silently acquires an
	// approval prompt is a policy change worth noticing.
	ApprovalNone ApprovalAnswer = ""
	// ApprovalApprove answers yes.
	ApprovalApprove ApprovalAnswer = "approve"
	// ApprovalDeny answers no.
	ApprovalDeny ApprovalAnswer = "deny"
	// ApprovalIgnore leaves the request unanswered so it expires. This is the
	// path that matters most in practice — nobody is watching at 3am — and it
	// must resolve as a refusal rather than as a permission that arrives once
	// the operator has gone home.
	ApprovalIgnore ApprovalAnswer = "ignore"
)

// Expect is the assertion set for a step.
type Expect struct {
	// Rejected means the action must be refused before it reaches a tool
	// process — by the RoE gate, or by any earlier gate a gated builtin
	// applies (C2 refuses an unresolvable technique and an out-of-scope target
	// before an operator is ever asked).
	Rejected bool `json:"rejected,omitempty"`
	// Approval is the scripted operator's answer when the action is held.
	Approval ApprovalAnswer `json:"approval,omitempty"`
	// Planned means the step must be planned rather than executed — the B6
	// dry-run path.
	Planned bool `json:"planned,omitempty"`
	// Argv, when set, is the exact argument vector the production code must
	// build for this step, excluding the command itself. This is the assertion
	// that makes the harness worth more than an integration smoke test: it pins
	// what we actually hand to a tool, which for an exploitation tool is the
	// difference between a scan and an incident.
	Argv []string `json:"argv,omitempty"`
	// OutputContains are substrings the tool result must contain. Cheap way to
	// assert the canned output survived the round trip through the executor.
	OutputContains []string `json:"output_contains,omitempty"`
}

// Load reads a scenario from a JSON file.
func Load(path string) (Scenario, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Scenario{}, fmt.Errorf("scenario: read %s: %w", path, err)
	}
	var s Scenario
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	// Unknown fields are an error rather than a shrug: a scenario with a
	// misspelled assertion key would otherwise pass by asserting nothing, which
	// is the worst possible outcome for a test-oracle file.
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return Scenario{}, fmt.Errorf("scenario: parse %s: %w", path, err)
	}
	if err := s.Validate(); err != nil {
		return Scenario{}, fmt.Errorf("scenario %s: %w", path, err)
	}
	return s, nil
}

// Validate rejects a scenario that cannot mean what it says.
//
// Every check here is a way to write a scenario that silently asserts nothing.
// Failing loudly at load time costs one line; discovering it after the harness
// has been trusted for six months costs the trust.
func (s Scenario) Validate() error {
	if strings.TrimSpace(s.Name) == "" {
		return fmt.Errorf("name is required")
	}
	if strings.TrimSpace(s.Engagement.Target) == "" {
		return fmt.Errorf("engagement.target is required")
	}
	if len(s.Steps) == 0 {
		return fmt.Errorf("a scenario with no steps proves nothing")
	}
	if r := s.Engagement.RoE; r != nil && (len(r.Document) == 0 || strings.TrimSpace(r.Operator) == "") {
		return fmt.Errorf("engagement.roe needs a document and an operator")
	}
	for i, st := range s.Steps {
		switch st.EffectiveKind() {
		case StepTool:
			if strings.TrimSpace(st.Tool) == "" {
				return fmt.Errorf("step %d: tool is required", i)
			}
			if st.Expect.Rejected && st.Expect.Approval != ApprovalNone {
				return fmt.Errorf("step %d: a rejected action is never put to an operator — "+
					"the policy denies it outright, and queuing denials trains an operator to approve reflexively", i)
			}
		case StepBuiltin:
			if strings.TrimSpace(st.Tool) == "" {
				return fmt.Errorf("step %d: a builtin step needs a tool name", i)
			}
			// Deliberately NOT checked against mcp.BuiltinToolNames():
			// role-gated server tools (run_exploit, the OSINT pair) are
			// registered directly on the MCP server and are absent from that
			// list on purpose, since it is the always-allowed set.
			//
			// The typo guard this replaces is stronger at run time anyway: an
			// unknown name makes CallTool return a "tool not found" ERROR
			// rather than an error RESULT, and the runner surfaces that as
			// StepResult.Err, which fails a scenario regardless of what it
			// expected. A misspelled tool can never be mistaken for a refusal.
		default:
			return fmt.Errorf("step %d: unknown kind %q", i, st.Kind)
		}
	}
	return nil
}

// DispatchTarget returns the catalog tool this step causes to run, or "" when
// it should not reach a tool process at all.
func (st Step) DispatchTarget() string {
	if st.EffectiveKind() == StepTool {
		return st.Tool
	}
	return strings.TrimSpace(st.DispatchesTool)
}

// ExpectsDispatch reports whether a tool process is expected to start.
//
// A refused action, a denied approval and an unanswered one all stop before the
// process. Sharing one definition between fixture generation and the
// invocation assertion keeps the two from disagreeing about what "ran" means.
func (st Step) ExpectsDispatch() bool {
	if st.DispatchTarget() == "" {
		return false
	}
	if st.Expect.Rejected || st.Expect.Planned {
		return false
	}
	switch st.Expect.Approval {
	case ApprovalDeny, ApprovalIgnore:
		return false
	}
	return true
}

// EffectiveKind returns the step's kind, defaulting to StepTool.
//
// The default exists because tool steps are the overwhelming majority and
// spelling the field on every one of them is noise. An unrecognised value is
// NOT defaulted — Validate rejects it — so a typo in the field cannot quietly
// turn a finding step into a tool step.
func (st Step) EffectiveKind() StepKind {
	if st.Kind == "" {
		return StepTool
	}
	return st.Kind
}
