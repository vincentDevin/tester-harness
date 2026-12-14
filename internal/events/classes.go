package events

// TypeAuditGap records events the persistence path dropped: how many, between
// when, and why. It is written as soon as the path can write again, so the
// log itself says where it is incomplete.
const TypeAuditGap = "audit_gap"

// Every event type is accountability or telemetry. An accountability event
// records who did what under which authority, or what was refused: an audit
// must not lose one. Telemetry is written on a best-effort path, and what it
// drops is recorded as an audit gap.
var (
	accountability = set(
		TypeScopeViolation, TypeEgressDenied, TypeAuthFailed, TypeToolACLViolation,
		TypeEngagementStarted, TypeEngagementFinished, TypeEngagementOutcome, TypeEngagementOutcomeRecomputed, TypeEngagementHeld, TypeEngagementReleased, TypeEngagementStopped,
		TypeEngagementExported,
		TypeFindingStatusChanged, TypeFindingAssigned,
		TypeApprovalRequested, TypeApprovalDecided, TypeDeviationApproved, TypeApprovalDecisionRecorded, TypeApprovalDecisionRefused,
		TypeCheckpointOpened, TypeCheckpointWithdrawn, TypeCheckpointAnswered,
		TypeExploitAttempted, TypeProofValidated,
		TypeAuthorizationRecorded, TypeAuthorizationAttached, TypeAuthorizationScope,
		TypeAssetClassesChanged, TypeCampaignChanged, TypeOpsecPostureChanged,
		TypeOperatorCreated, TypeOperatorKeyEnrolled, TypeOperatorKeyRevoked, TypeOperatorDisabled, TypeClientKeyDeclared,
		TypeRoEDrafted, TypeRoESigned, TypeRoESuperseded,
		TypeRetestOpened, TypeRetestStarted, TypeRetestChecked, TypeRetestFinished, TypeScreenshotCaptured, TypeCVEImported, TypeDetectionPackImported, TypeDetectionRuleGenerated, TypeDetectionRuleReviewed, TypeDetectionRegressed, TypeDetectionAdjudicated, TypeCVEAsserted, TypeCVEMatchTriaged,
		TypeTicketCreated, TypeOperatorTerminalCommand,
		TypeBeaconTestDeployed,
		TypeAuditGap, TypeInstanceStarted,
		TypePoCDrafted, TypePoCSubmitted, TypePoCReviewed,
		TypeMitigationProposed, TypeMitigationValidated, TypeMitigationRejected,
		TypeLessonDerived, TypeLessonAdopted, TypeLessonRejected, TypeLessonRolledBack,
		TypeCapabilityStaged, TypeCapabilityReloaded, TypeCapabilityFailed, TypeCapabilityRejected, TypeCapabilityRolledBack,
		TypeVantageArtifactRecorded, TypeCrossVantageReuse,
		TypeArtifactLedgerCreated, TypeArtifactTornDown, TypeArtifactOutstanding, TypeArtifactCloseoutReport,
		TypeCapturedSecretRecorded, TypeCapturedSecretUsed, TypeCapturedSecretDestroyed, TypeCapturedSecretCloseout,
	)
	telemetry = set(
		TypeToolCall, TypeVulnerabilityRecorded, TypeConnectionConnected, TypeConnectionDisconnected,
		TypeFindingLinked, TypeFindingPriorityChanged, TypeObjectiveAdded, TypeObjectiveUpdated, TypeKnowledgeRetrieved,
		TypeAnomalyDetected, TypePayloadGenerated, TypeDiscoverySweep, TypeDiscoveryHost, TypeOSINTSweep, TypeScheduledJobRun,
		TypeBeaconTestTornDown, TypeBeaconTestReaped, TypeBeaconTestFailed, TypeRoEApplied,
	)
)

func set(types ...string) map[string]bool {
	m := make(map[string]bool, len(types))
	for _, t := range types {
		m[t] = true
	}
	return m
}

// IsAccountability reports whether an audit must not lose events of a type.
func IsAccountability(typ string) bool { return accountability[typ] }
