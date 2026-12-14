package mcp

// Built-in (control-plane) tool names. The exported string constants are the
// canonical tool names; BuiltinToolNames returns the ACL-exempt set that every
// role may call, deliberately excluding the role-gated recon tools
// (osint_sweep, research_*).

const (
	ToolRecordVulnerability = "record_vulnerability"

	ToolListKnowledgeRiskTypes = "list_knowledge_risk_types"
	ToolSearchKnowledgeBase    = "search_knowledge_base"

	ToolListSkills = "list_skills"
	ToolReadSkill  = "read_skill"

	ToolAddObjective    = "add_objective"
	ToolGetObjective    = "get_objective"
	ToolListObjectives  = "list_objectives"
	ToolUpdateObjective = "update_objective"

	ToolStartEngagement    = "start_engagement"
	ToolFinishEngagement   = "finish_engagement"
	ToolGetEngagement      = "get_engagement"
	ToolEngagementOutcome  = "engagement_outcome"
	ToolLinkFindings       = "link_findings"
	ToolSetEngagementOpsec = "set_engagement_opsec"
	ToolListAuthorizations = "list_authorizations"
	ToolProposeRoE         = "propose_roe"
	ToolGetRoE             = "get_roe"

	ToolAskOperator        = "ask_operator"
	ToolGetCheckpoint      = "get_checkpoint"
	ToolListCheckpoints    = "list_checkpoints"
	ToolWithdrawCheckpoint = "withdraw_checkpoint"

	ToolRecordScopeCoverage = "record_scope_coverage"
	ToolExploitCandidates   = "exploit_candidates"
	ToolAdjudicateAttempt   = "adjudicate_attempt"
	ToolRenderReport        = "render_report"

	// Read-only detection tools: any role may read coverage, its own footprint
	// and the rule corpus. adjudicate records a verdict, never acts on a target.
	ToolAdjudicate        = "adjudicate"
	ToolSelfDetectability = "self_detectability"
	ToolCoverageGaps      = "coverage_gaps"
	ToolCoverageGrid      = "coverage_grid"
	ToolOpsecProfile      = "opsec_profile"
	ToolDetectionRules    = "detection_rules"
	ToolValidationRuns    = "validation_runs"

	ToolPrioritizeFinding    = "prioritize_finding"
	ToolPrioritizeEngagement = "prioritize_engagement"

	ToolDiffEngagements   = "diff_engagements"
	ToolEngagementHistory = "get_engagement_history"
	ToolTraverseKillChain = "traverse_kill_chain"
	ToolGetAssetGraph     = "get_asset_graph"

	ToolListHTTPExchanges       = "list_http_exchanges"
	ToolRecordVantageArtifact   = "record_vantage_artifact"
	ToolListVantageArtifacts    = "list_vantage_artifacts"
	ToolAnalyzeCookies          = "analyze_cookies"
	ToolRegisterCreatedArtifact = "register_created_artifact"
	ToolListCreatedArtifacts    = "list_created_artifacts"
	ToolCaptureSecret           = "capture_secret"
	ToolListCapturedSecrets     = "list_captured_secrets"
	ToolUseCapturedSecret       = "use_captured_secret"
	ToolAnnotateAttempt         = "annotate_attempt"
	ToolRetestEngagement        = "retest_engagement"
	ToolCVEMatches              = "cve_matches"
	ToolCVELookup               = "cve_lookup"
	ToolAssertCVE               = "assert_cve"

	ToolTmuxSend = "tmux-send"
	// ToolCaptureScreenshot renders a page in the sandbox; like tmux-send it
	// reaches a target, so it is paced and role-gated, never always allowed.
	ToolCaptureScreenshot = "capture_screenshot"
	ToolTmuxCapture       = "tmux-capture"

	ToolScheduleCreate     = "schedule_create"
	ToolScheduleList       = "schedule_list"
	ToolScheduleDelete     = "schedule_delete"
	ToolScheduleRunNow     = "schedule_run_now"
	ToolScheduleSetEnabled = "schedule_set_enabled"
	ToolDiscoverySweep     = "discovery_sweep"
	ToolJobRuns            = "job_runs"

	// osint_sweep + research_* are recon-role-gated, not control-plane: they are
	// deliberately NOT in BuiltinToolNames (the always-allowed / ACL-exempt
	// set), so only roles whose allow-list includes them may call them.
	ToolOSINTSweep     = "osint_sweep"
	ToolResearchAppend = "research_append"
	ToolResearchGet    = "research_get"

	// PoC artifact tools: drafting, submitting and listing a proof-of-concept
	// are control-plane — none reaches a target, and approval is an operator
	// action with no agent tool at all.
	ToolDraftPoC  = "draft_poc"
	ToolSubmitPoC = "submit_poc"
	ToolListPoCs  = "list_pocs"

	// Mitigation tools: proposing composes a candidate from recorded data and
	// lists its gates; nothing here can validate one. Only a recorded detection
	// verdict or retest moves a mitigation.
	ToolProposeMitigation    = "propose_mitigation"
	ToolListMitigations      = "list_mitigations"
	ToolListLessonCandidates = "list_lesson_candidates"

	// Capability layer: staging a data-only revision and reading revisions are
	// control-plane; reload, reject and rollback are operator-signed actions
	// with no agent tool at all.
	ToolStageCapabilityRevision = "stage_capability_revision"
	ToolListCapabilityRevisions = "list_capability_revisions"
	ToolGetCapabilityRevision   = "get_capability_revision"
)

// untrustedOutputTools are builtins whose results carry text that originated
// with a target or a third party: live terminal output, sweep and banner data,
// and stored findings/evidence recorded from target content. The server frames
// them like sandbox tool output (SetUntrustedBoundary).
var untrustedOutputTools = map[string]struct{}{
	ToolTmuxSend:             {},
	ToolTmuxCapture:          {},
	ToolOSINTSweep:           {},
	ToolDiscoverySweep:       {},
	ToolJobRuns:              {},
	ToolResearchGet:          {},
	ToolGetEngagement:        {},
	ToolEngagementHistory:    {},
	ToolDiffEngagements:      {},
	ToolRenderReport:         {},
	ToolTraverseKillChain:    {},
	ToolGetAssetGraph:        {},
	ToolAdjudicateAttempt:    {},
	ToolExploitCandidates:    {},
	ToolPrioritizeFinding:    {},
	ToolPrioritizeEngagement: {},
	ToolListHTTPExchanges:    {},
	ToolAnalyzeCookies:       {},
	ToolListCreatedArtifacts: {},
	ToolUseCapturedSecret:    {},
	ToolAdjudicate:           {},
	ToolDetectionRules:       {},
	ToolValidationRuns:       {},
	ToolCVEMatches:           {},
	ToolCVELookup:            {},
	ToolListMitigations:      {},
	ToolProposeMitigation:    {},
	ToolListLessonCandidates: {},
	"shodan_search":          {},
	"censys_search":          {},
}

func BuiltinToolNames() []string {
	return []string{
		ToolRecordVulnerability,
		ToolListKnowledgeRiskTypes,
		ToolSearchKnowledgeBase,
		ToolListSkills,
		ToolReadSkill,
		ToolAddObjective,
		ToolGetObjective,
		ToolListObjectives,
		ToolUpdateObjective,
		ToolStartEngagement,
		ToolFinishEngagement,
		ToolGetEngagement,
		ToolEngagementOutcome,
		ToolLinkFindings,
		ToolSetEngagementOpsec,
		ToolListAuthorizations,
		ToolProposeRoE,
		ToolGetRoE,
		ToolAskOperator,
		ToolGetCheckpoint,
		ToolListCheckpoints,
		ToolWithdrawCheckpoint,
		ToolRecordScopeCoverage,
		ToolExploitCandidates,
		ToolAdjudicateAttempt,
		ToolAdjudicate,
		ToolSelfDetectability,
		ToolCoverageGaps,
		ToolCoverageGrid,
		ToolOpsecProfile,
		ToolDetectionRules,
		ToolValidationRuns,
		ToolRenderReport,
		ToolPrioritizeFinding,
		ToolPrioritizeEngagement,
		ToolDiffEngagements,
		ToolEngagementHistory,
		ToolTraverseKillChain,
		ToolGetAssetGraph,
		ToolListHTTPExchanges,
		ToolRecordVantageArtifact,
		ToolListVantageArtifacts,
		ToolAnalyzeCookies,
		ToolRegisterCreatedArtifact,
		ToolListCreatedArtifacts,
		ToolCaptureSecret,
		ToolListCapturedSecrets,
		ToolUseCapturedSecret,
		ToolAnnotateAttempt,
		ToolRetestEngagement,
		ToolCVEMatches,
		ToolCVELookup,
		ToolAssertCVE,
		ToolTmuxSend,
		ToolCaptureScreenshot,
		ToolTmuxCapture,
		ToolScheduleCreate,
		ToolScheduleList,
		ToolScheduleDelete,
		ToolScheduleRunNow,
		ToolScheduleSetEnabled,
		ToolDiscoverySweep,
		ToolJobRuns,
		ToolDraftPoC,
		ToolSubmitPoC,
		ToolListPoCs,
		ToolProposeMitigation,
		ToolListMitigations,
		ToolListLessonCandidates,
		ToolStageCapabilityRevision,
		ToolListCapabilityRevisions,
		ToolGetCapabilityRevision,
	}
}
