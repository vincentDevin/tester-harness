// Package builtin implements the harness's built-in security tools and registers
// them on the MCP server. RegisterAll wires every tool family — engagements,
// objectives, vulnerabilities, exploits, payloads, beacons, OSINT and OSINT
// sweeps, autonomy/scheduling, alerting, coverage and opsec — against its
// Postgres stores, event bus and sandboxes through a single RegisterDeps. Tool
// handlers run through the server's gated executor, never shelling out directly.
package builtin

import (
	"context"
	"errors"
	"tester-harness/internal/alerting"
	"tester-harness/internal/artifactledger"
	"tester-harness/internal/attck/grid"
	"tester-harness/internal/beacontest"
	"tester-harness/internal/capability"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/detection"
	"tester-harness/internal/detevents"
	"tester-harness/internal/discovery"
	"tester-harness/internal/egress"
	"tester-harness/internal/events"
	"tester-harness/internal/evidence"
	"tester-harness/internal/execgate"
	"tester-harness/internal/knowledge"
	"tester-harness/internal/mcp"
	"tester-harness/internal/osint"
	"tester-harness/internal/redact"
	"tester-harness/internal/report"
	"tester-harness/internal/retest"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/scheduler"
	"tester-harness/internal/secretvault"
	"tester-harness/internal/skills"

	"go.uber.org/zap"
)

type RegisterDeps struct {
	Server *mcp.Server
	Pool   *pgdb.Pool
	Bus    events.Bus
	Logger *zap.Logger

	MCPSessions      *pgdb.MCPSessions
	Authorizations   *pgdb.Authorizations
	Engagements      *pgdb.Engagements
	ToolRuns         *pgdb.ToolRuns
	Detections       *pgdb.DetectionResults
	Observations     *pgdb.TechniqueObservations
	Packs            *pgdb.DetectionPacks
	BackendHealth    *pgdb.BackendHealthStore
	ExploitAttempts  *pgdb.ExploitAttempts
	ExploitCatalogue *pgdb.ExploitCatalogue
	DiscoveredHosts  *pgdb.DiscoveredHosts
	Approvals        *pgdb.Approvals
	InterceptRules   *pgdb.InterceptRules
	PayloadArtifacts *pgdb.PayloadArtifacts
	ArtifactLedger   *artifactledger.Service
	SecretVault      *secretvault.Service
	VantageArtifacts *pgdb.VantageArtifacts

	ScheduledJobs *pgdb.ScheduledJobs
	JobRuns       *pgdb.JobRuns
	Scheduler     *scheduler.Scheduler
	Sweeper       *discovery.Sweeper
	BeaconEngine  *beacontest.Engine

	AlertWebhooks   *pgdb.AlertWebhooks
	AlertDispatcher *alerting.Dispatcher

	Evidence      *evidence.Store
	EvidenceIndex *pgdb.EvidenceIndex
	Reports       *report.Builder
	Redactor      *redact.Redactor
	OSINTSecrets  *osint.Secrets
	// Egress makes the clients of tools that dial out from the harness
	// process; nil applies its defaults.
	Egress *egress.Governor

	// LearningEnabled is the deployment's HARNESS_LEARNING flag; off means no
	// adoption, ever.
	LearningEnabled bool

	// Retests sets up retests of engagements; nil without Postgres.
	Retests *retest.Service

	OSINTSweeper  *osint.Sweeper
	OSINTAssets   *pgdb.OSINTAssets
	ResearchNotes *pgdb.ResearchNotes

	RoleToolsFor   func(roleID string) []string
	DefaultSandbox sandbox.Config
	// ReleaseSandbox removes a finished engagement's sandbox container (nil when
	// engagements share one sandbox).
	ReleaseSandbox func(ctx context.Context, engagementID int64)
	// ShellGate gates tmux-send like exec (the executor's GateShellCommand).
	ShellGate  ShellGate
	Sandboxes  map[string]sandbox.Config
	SaltPrefix string
	// DetectionSource is the configured SIEM for adjudication; nil when none.
	DetectionSource detection.Source
	SafeMode        bool

	KnowledgeEnabled   bool
	KnowledgeRetriever *knowledge.Retriever
	KnowledgeManager   *knowledge.Manager
	SkillsManager      *skills.Manager
	SkillStats         SkillStatsStorage
	// Capabilities is the hot-reloadable capability layer; nil without Postgres.
	Capabilities *capability.Service
}

func RegisterAll(d RegisterDeps) {

	findingPriority := pgdb.NewFindingPriority(d.Pool)

	registerObjectiveTools(d.Server, d.Pool, d.Bus, d.Logger)
	registerVantageArtifactTools(d.Server, d.VantageArtifacts, d.Logger)

	// The accountability floor is immutable on every registered entrypoint:
	// engagements always need a client authorization and always start planned
	// until their operator-signed Rules of Engagement are in force.
	var artifactCloseout func(context.Context, int64) (artifactledger.Report, error)
	if d.ArtifactLedger != nil || d.SecretVault != nil {
		artifactCloseout = func(ctx context.Context, engagementID int64) (artifactledger.Report, error) {
			var report artifactledger.Report
			var err error
			if d.ArtifactLedger != nil {
				report, err = d.ArtifactLedger.CloseOut(ctx, engagementID)
			}
			if d.SecretVault != nil {
				if srep, serr := d.SecretVault.DestroyAll(ctx, engagementID); serr != nil {
					err = errors.Join(err, serr)
				} else if d.Logger != nil {
					d.Logger.Info("Captured-secret close-out after finish",
						zap.Int64("engagement_id", engagementID), zap.Int("destroyed", srep.Destroyed), zap.Int("outstanding", srep.Outstanding))
				}
			}
			return report, err
		}
	}
	registerEngagementTools(d.Server, d.MCPSessions, d.Pool, d.Bus, d.RoleToolsFor, d.Authorizations, true, true, execgate.NewOperatorApproval(d.Approvals), d.ReleaseSandbox, d.Logger, artifactCloseout)
	registerArtifactLedgerTools(d.Server, d.ArtifactLedger, d.Logger)
	registerSecretVaultTools(secretDeps{server: d.Server, vault: d.SecretVault, approval: execgate.NewOperatorApproval(d.Approvals), logger: d.Logger})
	registerRoETools(d.Server, pgdb.NewRoEs(d.Pool), d.Bus, d.Logger)
	registerCheckpointTools(checkpointDeps{
		server: d.Server, checkpoints: pgdb.NewCheckpoints(d.Pool), engagements: pgdb.NewEngagements(d.Pool),
		redactor: d.Redactor, bus: d.Bus, logger: d.Logger,
	})

	registerTmuxTools(d.Server, d.DefaultSandbox, d.ShellGate, d.Logger)
	registerScreenshotTool(screenshotDeps{
		server: d.Server, gate: d.ShellGate, defaultSandbox: d.DefaultSandbox, findings: d.Engagements,
		roes: pgdb.NewRoEs(d.Pool), store: d.Evidence, index: d.EvidenceIndex, bus: d.Bus, logger: d.Logger, probe: probeInSandbox,
	})

	exchanges := pgdb.NewHTTPExchanges(d.Pool)
	recipes := pgdb.NewRetestRecipes(d.Pool)
	registerVulnerabilityTool(vulnerabilityDeps{server: d.Server, engagements: d.Engagements, priority: findingPriority, authz: d.Authorizations,
		toolRuns: d.ToolRuns, exchanges: exchanges, recipes: recipes, evidence: d.Evidence, bus: d.Bus, logger: d.Logger})
	registerHTTPExchangeTools(d.Server, exchanges, d.Logger)
	registerCookieAnalysisTool(d.Server, d.Logger)
	registerAttemptNoteTool(d.Server, pgdb.NewAttemptNotes(d.Pool), d.Redactor, d.Logger)
	var retests retestOpener
	if d.Retests != nil {
		retests = d.Retests
	}
	registerRetestTool(d.Server, retests, d.Bus, d.Logger)
	registerCVETools(cveDeps{server: d.Server, cves: pgdb.NewCVEs(d.Pool), matches: pgdb.NewCVEMatches(d.Pool), bus: d.Bus, logger: d.Logger})
	registerScopeCoverageTool(d.Server, d.Engagements, d.Logger)
	registerPriorityTools(priorityDeps{
		server:      d.Server,
		engagements: d.Engagements,
		priority:    findingPriority,
		logger:      d.Logger,
	})
	registerCoverageGapsTool(d.Server, d.Packs, d.Logger)
	registerDetectionRulesTool(d.Server, d.Packs, d.Logger)
	registerValidationRunsTool(d.Server, pgdb.NewValidationRuns(d.Pool), d.ScheduledJobs, d.Logger)
	registerCoverageGridTool(d.Server, grid.Stores{
		Campaign: pgdb.NewCampaignTechniques(d.Pool), Attempts: d.ExploitAttempts, Detections: d.Detections,
		Observations: d.Observations, Findings: d.Engagements,
	}, d.Logger)
	registerOpsecProfileTool(d.Server, d.Logger)

	registerBeaconTools(beaconDeps{
		server:      d.Server,
		engine:      d.BeaconEngine,
		engagements: d.Engagements,
		authz:       d.Authorizations,
		approvals:   d.Approvals,
		rules:       d.InterceptRules,
		sandboxes:   d.Sandboxes,
		logger:      d.Logger,
	})

	registerAlertWebhookTools(d.Server, d.AlertWebhooks, d.Approvals, d.AlertDispatcher, d.Logger)

	registerOSINTTools(d.Server, d.OSINTSecrets, d.BackendHealth, d.Egress, d.Logger)

	registerOSINTSweepTools(osintSweepDeps{
		server:      d.Server,
		sweeper:     d.OSINTSweeper,
		assets:      d.OSINTAssets,
		notes:       d.ResearchNotes,
		engagements: d.Engagements,
		logger:      d.Logger,
	})

	registerAutonomyTools(autonomyDeps{
		server:    d.Server,
		jobs:      d.ScheduledJobs,
		runs:      d.JobRuns,
		scheduler: d.Scheduler,
		sweeper:   d.Sweeper,
		approval:  execgate.NewOperatorApproval(d.Approvals),
		logger:    d.Logger,
	})

	registerExploitTools(exploitDeps{
		server:      d.Server,
		engagements: d.Engagements,
		priority:    findingPriority,
		attempts:    d.ExploitAttempts,
		cat:         d.ExploitCatalogue,
		pocs:        pgdb.NewPoCArtifacts(d.Pool),
		signoffs:    pgdb.NewSignoffs(d.Pool),
		authz:       d.Authorizations,
		approvals:   d.Approvals,
		evidence:    d.Evidence,
		redactor:    d.Redactor,
		bus:         d.Bus,
		safeMode:    d.SafeMode,
		logger:      d.Logger,
		sandboxes:   d.Sandboxes,
		saltPrefix:  d.SaltPrefix,
		roes:        pgdb.NewRoEs(d.Pool),
		deviations:  deviationsOf(d.Pool),
		recipes:     recipes,
	})

	registerExploitCandidatesTool(candidateDeps{
		server:      d.Server,
		cat:         d.ExploitCatalogue,
		engagements: d.Engagements,
		hosts:       d.DiscoveredHosts,
		logger:      d.Logger,
	})

	// A collector over the engagement's recorded evidence feeds both the
	// evaluated source and the self-detectability report.
	var evidenceEvents *detevents.Collector
	if d.Pool != nil && d.Evidence != nil {
		evidenceEvents = detevents.NewCollector(pgdb.NewHTTPExchanges(d.Pool), d.Evidence,
			detevents.Sources{Tests: pgdb.NewPersistenceTests(d.Pool), Runs: pgdb.NewToolRuns(d.Pool)})
	}
	// The evaluated source runs imported rules over that evidence — a verdict
	// with no external SIEM.
	var evaluated detection.Source
	if evidenceEvents != nil && d.Packs != nil {
		evaluated = evaluatedSource{collector: evidenceEvents, rules: d.Packs}
	}
	registerDetectionTools(detectionDeps{
		server:       d.Server,
		attempts:     d.ExploitAttempts,
		results:      d.Detections,
		observations: d.Observations,
		siem:         d.DetectionSource,
		evaluated:    evaluated,
		bus:          d.Bus,
		logger:       d.Logger,
	})
	registerSelfDetectabilityTool(d.Server, evidenceEvents, d.Packs, d.Logger)

	// Detection generation authors a rule from the engagement's own evidence.
	if d.Observations != nil && evidenceEvents != nil && d.Pool != nil {
		registerGenerateDetectionTool(d.Server, d.Observations, evidenceEvents, pgdb.NewGeneratedRules(d.Pool), d.Bus, d.Logger)
	}

	registerReportTools(reportDeps{
		server:   d.Server,
		builder:  d.Reports,
		evidence: d.Evidence,
		index:    d.EvidenceIndex,
		logger:   d.Logger,
	})

	registerPayloadTools(payloadDeps{
		server:      d.Server,
		engagements: d.Engagements,
		payloads:    d.PayloadArtifacts,
		sandbox:     d.DefaultSandbox,
		attempts:    d.ExploitAttempts,
		authz:       d.Authorizations,
		approvals:   d.Approvals,
		evidence:    d.Evidence,
		redactor:    d.Redactor,
		bus:         d.Bus,
		safeMode:    d.SafeMode,
		logger:      d.Logger,
	})

	registerPoCTools(pocDeps{
		server: d.Server,
		pocs:   pgdb.NewPoCArtifacts(d.Pool),
		bus:    d.Bus,
		logger: d.Logger,
	})

	// The lesson view is read-only: an agent may see what the loop proposes,
	// never adopt or roll one back.
	if d.Pool != nil {
		registerLessonTools(d.Server, pgdb.NewLessons(d.Pool, d.LearningEnabled))
	}
	// The capability layer: agents stage and read revisions; only an
	// operator's signed adoption swaps one into the running process.
	registerCapabilityTools(d.Server, d.Capabilities)

	// The mitigation composer reads recorded adjudications and retests; it is
	// registered only where both exist, and nothing it exposes can validate one.
	if d.Pool != nil && d.Detections != nil && d.Engagements != nil {
		registerMitigationTools(mitigationDeps{
			server:      d.Server,
			mitigations: pgdb.NewMitigations(d.Pool),
			bus:         d.Bus,
			logger:      d.Logger,
		})
	}

	if d.KnowledgeEnabled && d.KnowledgeRetriever != nil && d.KnowledgeManager != nil {
		RegisterKnowledgeTool(d.Server, d.KnowledgeRetriever, d.KnowledgeManager, d.Bus, d.Logger)
	}

	if d.SkillsManager != nil {
		RegisterSkillsToolWithStorage(d.Server, d.SkillsManager, d.SkillStats, d.Logger)
	}
}

// deviationsOf is the deviation-policy reader, or nil without Postgres.
func deviationsOf(pool *pgdb.Pool) execgate.Deviations {
	if d := pgdb.NewDeviations(pool); d != nil {
		return d
	}
	return nil
}
