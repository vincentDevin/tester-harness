// Package events carries the activity-event stream. ActivityEvent is the record
// type and Bus the contract; MemBus is the in-memory implementation, keeping a
// bounded ring of recent events for fan-out to filtered subscribers while
// draining asynchronously, in batches, to an optional persistence Sink.
package events

import "time"

const (
	// TypeToolCall records one tool call.
	TypeToolCall = "tool_call"
	// TypeVulnerabilityRecorded records a finding.
	TypeVulnerabilityRecorded = "vulnerability_recorded"

	// TypeConnectionConnected records an MCP client connecting.
	TypeConnectionConnected    = "connection_connected"
	TypeConnectionDisconnected = "connection_disconnected"

	TypeScopeViolation = "scope_violation"
	// TypeEgressDenied records an outbound connection from the harness
	// process that the egress governor refused.
	TypeEgressDenied = "egress_denied"

	TypeEngagementStarted  = "engagement_started"
	TypeEngagementFinished = "engagement_finished"
	// TypeEngagementOutcome records that a finished engagement's outcome
	// ledger was written: its tool-call cost and when it was computed.
	TypeEngagementOutcome = "engagement_outcome"
	// TypeEngagementOutcomeRecomputed records an explicit recompute of an
	// engagement's outcome ledger, so a late change is reflected, not silent.
	TypeEngagementOutcomeRecomputed = "engagement_outcome_recomputed"
	TypeEngagementHeld              = "engagement_held"
	TypeEngagementReleased          = "engagement_released"
	TypeEngagementStopped           = "engagement_stopped"
	// TypeEngagementExported records an export of an engagement's record: the
	// manifest digest a recipient can compare, and who asked.
	TypeEngagementExported     = "engagement_exported"
	TypeFindingLinked          = "finding_linked"
	TypeFindingPriorityChanged = "finding_priority_changed"
	// TypeFindingStatusChanged records an operator's triage of a finding.
	TypeFindingStatusChanged = "finding_status_changed"
	// TypeFindingAssigned records a change to who fixes a finding, or by when.
	TypeFindingAssigned = "finding_assigned"

	TypeObjectiveAdded   = "objective_added"
	TypeObjectiveUpdated = "objective_updated"

	TypeKnowledgeRetrieved = "knowledge_retrieved"

	TypeAuthFailed       = "auth_failed"
	TypeToolACLViolation = "tool_acl_violation"

	TypeAnomalyDetected = "anomaly_detected"

	TypeApprovalRequested = "approval_requested"
	TypeApprovalDecided   = "approval_decided"
	TypeDeviationApproved = "deviation_approved"

	TypeApprovalDecisionRecorded = "approval_decision_recorded"
	TypeApprovalDecisionRefused  = "approval_decision_refused"

	TypeCheckpointOpened    = "checkpoint_opened"
	TypeCheckpointWithdrawn = "checkpoint_withdrawn"
	TypeCheckpointAnswered  = "checkpoint_answered"

	TypeExploitAttempted = "exploit_attempted"
	TypeProofValidated   = "proof_validated"
	TypePayloadGenerated = "payload_generated"

	TypeDiscoverySweep = "discovery_sweep"
	TypeDiscoveryHost  = "discovery_host"

	TypeOSINTSweep = "osint_sweep"

	TypeScheduledJobRun = "scheduled_job_run"

	TypeOpsecPostureChanged = "opsec_posture_changed"

	TypeAuthorizationRecorded = "authorization_recorded"
	TypeAuthorizationAttached = "authorization_attached"
	TypeAuthorizationScope    = "authorization_scope_recorded"

	TypeAssetClassesChanged = "asset_classes_changed"
	TypeCampaignChanged     = "campaign_changed"

	// TypeClientKeyDeclared records the model and prompt version an operator
	// declares drive a client key.
	TypeClientKeyDeclared = "client_key_declared"

	TypeOperatorCreated     = "operator_created"
	TypeOperatorKeyEnrolled = "operator_key_enrolled"
	TypeOperatorKeyRevoked  = "operator_key_revoked"
	TypeOperatorDisabled    = "operator_disabled"

	TypeRoEDrafted    = "roe_drafted"
	TypeRoESigned     = "roe_signed"
	TypeRoESuperseded = "roe_superseded"
	// TypeInstanceStarted records a harness process starting, with the
	// settings it enforces.
	TypeInstanceStarted = "instance_started"
	// TypeRoEApplied records how many sessions took a signed RoE.
	TypeRoEApplied = "roe_applied"

	// TypeRetestOpened (and the other retest_* types) records a retest of an
	// engagement: set up in an engagement of its own, its run started, what
	// it showed about each finding, and its end.
	TypeRetestOpened   = "retest_opened"
	TypeRetestStarted  = "retest_started"
	TypeRetestChecked  = "retest_checked"
	TypeRetestFinished = "retest_finished"

	// TypeCVEAsserted records an agent's statement of what a CVE affects,
	// for its engagement.
	TypeCVEAsserted = "cve_asserted"

	// TypeCVEMatchTriaged records the operator setting a CVE match aside or
	// promoting it to a finding.
	TypeCVEMatchTriaged = "cve_match_triaged"

	// TypeCVEImported records advisory data imported: its format, the digest
	// of the upload and what it held.
	TypeCVEImported = "cve_imported"

	// TypeDetectionPackImported records a detection-rule pack imported: its
	// name and version, the archive digest, the rule and skip counts and who
	// imported it.
	TypeDetectionPackImported = "detection_pack_imported"

	// TypeDetectionRuleGenerated records a detection rule generated from an
	// engagement's observed evidence: its id, format, techniques, the source it
	// came from and whether it validated.
	TypeDetectionRuleGenerated = "detection_rule_generated"

	// TypeDetectionRuleReviewed records an operator's decision on a generated
	// rule: the rule id, the new status (approved or rejected) and who decided.
	TypeDetectionRuleReviewed = "detection_rule_reviewed"

	// TypeDetectionRegressed records a validation pair that was detected on a
	// job's previous run and is missed now: the job, run, technique and box.
	TypeDetectionRegressed = "detection_regressed"

	// TypeDetectionAdjudicated records a verdict on a technique observation:
	// the observation, its kind, the source, the verdict, the alert that
	// decided it and who adjudicated.
	TypeDetectionAdjudicated = "detection_adjudicated"

	// TypeTicketCreated records a finding filed as a ticket with a tracker:
	// the tracker, its reference and who filed it.
	TypeTicketCreated = "ticket_created"

	// TypeOperatorTerminalCommand records an operator sending a command line to
	// one of an engagement's tmux sessions: the session, the masked line, its
	// digest and who sent it. It is written before the line runs.
	TypeOperatorTerminalCommand = "operator_terminal_command"

	// TypeScreenshotCaptured records a page rendered and kept as evidence:
	// its host, never its full URL.
	TypeScreenshotCaptured = "screenshot_captured"

	TypeBeaconTestDeployed = "beacon_test_deployed"
	TypeBeaconTestTornDown = "beacon_test_torn_down"
	TypeBeaconTestReaped   = "beacon_test_reaped"
	TypeBeaconTestFailed   = "beacon_test_failed"

	// TypePoCDrafted (and the other poc_* types) records a proof-of-concept
	// drafted by an agent, submitted for review, and the operator's review.
	TypePoCDrafted   = "poc_drafted"
	TypePoCSubmitted = "poc_submitted"
	TypePoCReviewed  = "poc_reviewed"

	// TypeMitigationProposed (and the other mitigation_* types) records a
	// candidate composed from recorded data and the gates that validate or
	// reject it. No tool writes a validated or rejected event.
	TypeMitigationProposed  = "mitigation_proposed"
	TypeMitigationValidated = "mitigation_validated"
	TypeMitigationRejected  = "mitigation_rejected"

	// TypeLessonDerived (and the other lesson_* types) records a candidate
	// derived deterministically from outcomes and the owner-gated adoption
	// or rollback of one. No silent state.
	TypeLessonDerived    = "lesson_derived"
	TypeLessonAdopted    = "lesson_adopted"
	TypeLessonRejected   = "lesson_rejected"
	TypeLessonRolledBack = "lesson_rolled_back"

	// Capability layer: a staged data-only revision, its signed reload and
	// rollback, and an automatic rollback when a reload fails.
	TypeCapabilityStaged     = "capability_revision_staged"
	TypeCapabilityReloaded   = "capability_reloaded"
	TypeCapabilityFailed     = "capability_reload_failed"
	TypeCapabilityRejected   = "capability_revision_rejected"
	TypeCapabilityRolledBack = "capability_revision_rolled_back"

	// TypeVantageArtifactRecorded records captured material bound to the
	// vantage it came from; TypeCrossVantageReuse records an operator's
	// approval or refusal to reuse it from another vantage.
	TypeVantageArtifactRecorded = "vantage_artifact_recorded"
	TypeCrossVantageReuse       = "cross_vantage_reuse"

	// TypeArtifactLedgerCreated (and the other artifact_* types) records an
	// artifact at creation, its verified teardown or outstanding state, and
	// the close-out report.
	TypeArtifactLedgerCreated  = "artifact_ledger_created"
	TypeArtifactTornDown       = "artifact_torn_down"
	TypeArtifactOutstanding    = "artifact_outstanding"
	TypeArtifactCloseoutReport = "artifact_closeout_report"

	// TypeCapturedSecretRecorded (and the other captured_secret_* types)
	// records encrypted typed evidence, its gated use, and destruction at
	// close-out with its report.
	TypeCapturedSecretRecorded  = "captured_secret_recorded"
	TypeCapturedSecretUsed      = "captured_secret_used"
	TypeCapturedSecretDestroyed = "captured_secret_destroyed"
	TypeCapturedSecretCloseout  = "captured_secret_closeout_report"
)

const (
	// PayloadAttemptID and the other Payload* keys name event payload fields.
	PayloadAttemptID = "attempt_id"
	// PayloadTechnique is an ATT&CK technique or module name.
	PayloadTechnique = "technique"
	// PayloadATTCKID is an ATT&CK technique ID.
	PayloadATTCKID       = "attck_technique_id"
	PayloadTargetAsset   = "target_asset"
	PayloadMode          = "mode"
	PayloadOutcome       = "outcome"
	PayloadCatalogue     = "catalogue"
	PayloadFailureCause  = "failure_cause"
	PayloadFailureBasis  = "failure_basis"
	PayloadPredicate     = "predicate_kind"
	PayloadVerdict       = "verdict"
	PayloadProofStrength = "proof_strength"
	PayloadReason        = "reason"
	PayloadArtifactID    = "artifact_id"
	PayloadFormat        = "format"
	PayloadFindingID     = "finding_id"
	PayloadFromOutcome   = "from"
	PayloadToOutcome     = "to"
	PayloadChangedInputs = "changed_inputs"
	PayloadHandle        = "handle"
	PayloadKeyID         = "key_id"
	PayloadLabel         = "label"
	PayloadMitigationID  = "mitigation_id"
	PayloadKind          = "kind"
	PayloadGate1         = "gate1"
	PayloadGate2         = "gate2"
	PayloadLessonID      = "lesson_id"
	PayloadSurface       = "surface"
	PayloadVersion       = "version"
	// PayloadRoEID and PayloadSignoffID name, on an action's event, the
	// signed Rules of Engagement in force when the action was admitted and
	// the operator signature that put them in force.
	PayloadRoEID     = "roe_id"
	PayloadSignoffID = "signoff_id"

	// PayloadDeviation is the category of an approval that strays from the
	// signed Rules of Engagement: tool or exploit.
	PayloadDeviation = "deviation"

	// PayloadApprovalID and the other approval keys name request and
	// decision payload fields.
	PayloadApprovalID = "approval_id"
	PayloadRule       = "rule"
	PayloadArgs       = "args"
	PayloadExpiresAt  = "expires_at"
	PayloadStatus     = "status"
	PayloadDecidedBy  = "decided_by"
	PayloadNote       = "note"
	// PayloadAssurance says how a human act was authenticated: signed (an
	// operator signature, PayloadDecisionSignoffID) or attested (typed).
	PayloadAssurance         = "assurance"
	PayloadDecisionSignoffID = "decision_signoff_id"
	// PayloadVantage and the related keys name vantage-scoped material fields.
	PayloadVantage     = "vantage"
	PayloadFromVantage = "from_vantage"
	PayloadToVantage   = "to_vantage"
)

const (
	// SourceMCPExternal and the other source constants name where an event
	// originated.
	SourceMCPExternal = "mcp_external"
	// SourceAgent is an action taken by a client agent.
	SourceAgent    = "agent"
	SourceSystem   = "system"
	SourceOperator = "operator"
)

const (
	// StatusRunning and the other status constants describe an act's outcome.
	StatusRunning = "running"
	// StatusCompleted is a successful outcome.
	StatusCompleted = "completed"
	// StatusFailed is a failed outcome.
	StatusFailed = "failed"
)

// ActivityEvent is one record on the activity stream and audit log.
type ActivityEvent struct {
	ID string `json:"id"`

	Type   string `json:"type"`
	Source string `json:"source"`

	ConnID string `json:"conn_id,omitempty"`

	ToolName   string `json:"tool_name,omitempty"`
	Status     string `json:"status,omitempty"`
	DurationMS int64  `json:"duration_ms,omitempty"`

	EngagementID int64  `json:"engagement_id,omitempty"`
	TargetID     string `json:"target_id,omitempty"`

	Title    string `json:"title,omitempty"`
	Severity string `json:"severity,omitempty"`

	Payload map[string]any `json:"payload,omitempty"`

	CreatedAt time.Time `json:"created_at"`

	// Persisted is set on an event already written, in the transaction of
	// the act it records: the bus fans it out but does not write it again.
	Persisted bool `json:"-"`
}
