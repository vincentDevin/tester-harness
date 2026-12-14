package mcp

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Reference kinds a tool argument can name. Each resolves to the target(s) of
// the engagement it belongs to.
const (
	RefEngagement  = "engagement"
	RefJob         = "job"
	RefObjective   = "objective"
	RefFinding     = "finding"
	RefAttempt     = "attempt"
	RefTest        = "persistence_test"
	RefObservation = "observation"
	RefTargetName  = "target"
)

// TargetRefResolver returns the target ids a reference belongs to. No ids means
// the reference does not exist or is not tied to any engagement; an empty-string
// id means it exists but has no engagement (treated as another target).
type TargetRefResolver func(ctx context.Context, kind, ref string) ([]string, error)

type refArg struct {
	arg  string
	kind string
	// requiredWhenPinned: the tool lists across engagements when the argument is
	// omitted, so a pinned session must name its own engagement.
	requiredWhenPinned bool
}

// engagementRefs declares, per tool, the arguments that reference an engagement
// or something owned by one. A pinned session may only reference its target.
var engagementRefs = map[string][]refArg{
	ToolGetEngagement:      {{arg: "id", kind: RefEngagement}},
	ToolEngagementOutcome:  {{arg: "engagement_id", kind: RefEngagement}},
	ToolFinishEngagement:   {{arg: "id", kind: RefEngagement}},
	ToolSetEngagementOpsec: {{arg: "engagement_id", kind: RefEngagement}},
	ToolLinkFindings: {
		{arg: "engagement_id", kind: RefEngagement},
		{arg: "from_finding_id", kind: RefFinding},
		{arg: "to_finding_id", kind: RefFinding},
	},
	ToolDiffEngagements: {
		{arg: "baseline_engagement_id", kind: RefEngagement},
		{arg: "current_engagement_id", kind: RefEngagement},
	},
	ToolEngagementHistory: {{arg: "target", kind: RefTargetName}},
	ToolRetestEngagement:  {{arg: "baseline_engagement_id", kind: RefEngagement}},
	ToolCaptureScreenshot: {{arg: "finding_id", kind: RefFinding}},
	ToolTraverseKillChain: {{arg: "from_finding_id", kind: RefFinding}},
	ToolGetAssetGraph:     {{arg: "engagement_id", kind: RefEngagement}},
	ToolSelfDetectability: {{arg: "engagement_id", kind: RefEngagement}},
	ToolCoverageGrid:      {{arg: "engagement_id", kind: RefEngagement}},
	// generate_detection authors a rule from one observation's evidence.
	"generate_detection": {{arg: "observation_id", kind: RefObservation}},
	ToolValidationRuns: {
		{arg: "engagement_id", kind: RefEngagement},
		{arg: "job_id", kind: RefJob},
	},
	ToolAdjudicate: {
		{arg: "observation_id", kind: RefObservation},
		{arg: "attempt_id", kind: RefAttempt},
		{arg: "test_id", kind: RefTest},
	},
	ToolRenderReport: {
		{arg: "engagement_id", kind: RefEngagement},
		{arg: "baseline_engagement_id", kind: RefEngagement},
		{arg: "finding_id", kind: RefFinding},
	},
	// A capability revision may cite a closed engagement outcome as provenance.
	ToolStageCapabilityRevision: {{arg: "engagement_id", kind: RefEngagement}},
	ToolAddObjective:            {{arg: "engagement_id", kind: RefEngagement}},
	ToolListObjectives:          {{arg: "engagement_id", kind: RefEngagement, requiredWhenPinned: true}},
	ToolGetObjective:            {{arg: "id", kind: RefObjective}},
	ToolUpdateObjective:         {{arg: "id", kind: RefObjective}},
	ToolOSINTSweep:              {{arg: "engagement_id", kind: RefEngagement}},
	ToolResearchAppend:          {{arg: "engagement_id", kind: RefEngagement}},
	ToolResearchGet:             {{arg: "engagement_id", kind: RefEngagement}},
	ToolDiscoverySweep:          {{arg: "engagement_id", kind: RefEngagement}},
	ToolScheduleCreate:          {{arg: "engagement_id", kind: RefEngagement}},
	ToolScheduleList:            {{arg: "engagement_id", kind: RefEngagement, requiredWhenPinned: true}},
	ToolScheduleDelete:          {{arg: "id", kind: RefJob}},
	ToolScheduleRunNow:          {{arg: "id", kind: RefJob}},
	ToolScheduleSetEnabled:      {{arg: "id", kind: RefJob}},
	ToolJobRuns: {
		{arg: "engagement_id", kind: RefEngagement},
		{arg: "job_id", kind: RefJob},
	},
	ToolAdjudicateAttempt: {{arg: "attempt_id", kind: RefAttempt}},
	ToolAnnotateAttempt:   {{arg: "attempt_id", kind: RefAttempt}},
	// A mitigation is composed from one finding and listed per engagement.
	ToolProposeMitigation: {{arg: "finding_id", kind: RefFinding}},
	ToolListMitigations: {
		{arg: "engagement_id", kind: RefEngagement, requiredWhenPinned: true},
		{arg: "finding_id", kind: RefFinding},
	},
	// beacon_test_teardown acts on one persistence test by id; a pinned session
	// may only reach its own target's tests (the engine also enforces that the
	// test belongs to the bound engagement).
	"beacon_test_teardown": {{arg: "test_id", kind: RefTest}},
	// run_exploit marks the referenced finding confirmed on success.
	"run_exploit":         {{arg: "finding_id", kind: RefFinding}},
	ToolExploitCandidates: {{arg: "finding_id", kind: RefFinding}},
	ToolPrioritizeFinding: {{arg: "finding_id", kind: RefFinding}},
	// prioritize_engagement lists across engagements when the id is omitted, so
	// a pinned session must name its own.
	ToolPrioritizeEngagement: {{arg: "engagement_id", kind: RefEngagement, requiredWhenPinned: true}},
}

// engagementRefArgName matches argument names that reference an engagement or
// something it owns.
var engagementRefArgName = regexp.MustCompile(`^(engagement_id|[a-z]+_engagement_id|job_id|[a-z_]*finding_id|attempt_id|observation_id)$`)

// UncoveredEngagementRefs lists "tool.argument" for every registered tool
// argument that looks like an engagement reference but is not checked by the
// session target pin: each one would let a pinned session reach another target.
// serve logs any at startup; tests require none.
func (s *Server) UncoveredEngagementRefs() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []string
	for name, def := range s.toolDefs {
		props, _ := def.InputSchema["properties"].(map[string]interface{})
		declared := map[string]bool{}
		for _, r := range engagementRefs[name] {
			declared[r.arg] = true
		}
		for arg := range props {
			if engagementRefArgName.MatchString(arg) && !declared[arg] {
				out = append(out, name+"."+arg)
			}
		}
	}
	sort.Strings(out)
	return out
}

// SetTargetRefResolver wires the lookup the session pin uses. Without one,
// pinned sessions are refused any engagement reference (fail closed).
func (s *Server) SetTargetRefResolver(fn TargetRefResolver) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.targetRefs = fn
}

// checkTargetPin refuses a call from a pinned session that references an
// engagement (or its jobs, objectives, findings, attempts) on another target.
func (s *Server) checkTargetPin(ctx context.Context, conn *Connection, name string, args map[string]interface{}) error {
	refs, ok := engagementRefs[name]
	if !ok || conn == nil {
		return nil
	}
	pin, pinName, _ := conn.Pin()
	if pin == "" {
		return nil
	}
	s.mu.RLock()
	resolve := s.targetRefs
	s.mu.RUnlock()
	for _, r := range refs {
		ref, present := refValue(args[r.arg])
		if !present {
			if r.requiredWhenPinned {
				return fmt.Errorf("this session is pinned to target %q: pass `%s` for one of its engagements", pinName, r.arg)
			}
			continue
		}
		if resolve == nil {
			return fmt.Errorf("this session is pinned to target %q and references cannot be verified, so %s is refused", pinName, name)
		}
		targets, err := resolve(ctx, r.kind, ref)
		if err != nil {
			return fmt.Errorf("could not verify that %s %s belongs to this session's target: %w", r.kind, ref, err)
		}
		for _, t := range targets {
			if t != pin {
				return fmt.Errorf("%s %s belongs to a different target than this session (pinned to %q). "+
					"A session works one target; start a new MCP session for another, or ask the operator", r.kind, ref, pinName)
			}
		}
	}
	return nil
}

func refValue(v interface{}) (string, bool) {
	switch x := v.(type) {
	case nil:
		return "", false
	case string:
		x = strings.TrimSpace(x)
		return x, x != ""
	case float64:
		return strconv.FormatInt(int64(x), 10), true
	case int:
		return strconv.Itoa(x), true
	case int64:
		return strconv.FormatInt(x, 10), true
	case jsonNumber:
		return x.String(), true
	default:
		return fmt.Sprint(x), true
	}
}

type jsonNumber interface{ String() string }
