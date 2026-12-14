// Package serve composes the running harness. Setup reads config, opens the
// Postgres pool and stores, builds the MCP server with all built-in tools, the
// event bus, scheduler, metrics and the REST/OpenAI gateway, and returns a
// Harness holding the assembled handlers plus the key manager and role resolvers
// the HTTP layer needs. It also runs the server's background loops, including the
// activity hash-chain sealer.
package serve

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"

	"tester-harness/internal/accountability"
	"tester-harness/internal/alerting"
	"tester-harness/internal/artifactledger"
	"tester-harness/internal/attck/grid"
	"tester-harness/internal/beacontest"
	"tester-harness/internal/builtin"
	"tester-harness/internal/canary"
	"tester-harness/internal/capability"
	"tester-harness/internal/catalogue"
	"tester-harness/internal/config"
	"tester-harness/internal/control"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/detection"
	"tester-harness/internal/detevents"
	"tester-harness/internal/discovery"
	"tester-harness/internal/egress"
	"tester-harness/internal/events"
	"tester-harness/internal/evidence"
	"tester-harness/internal/execgate"
	"tester-harness/internal/feeds"
	"tester-harness/internal/governor"
	"tester-harness/internal/httpapi"
	"tester-harness/internal/instancekey"
	"tester-harness/internal/knowledge"
	"tester-harness/internal/learning"
	"tester-harness/internal/mcp"
	"tester-harness/internal/metrics"
	"tester-harness/internal/opsecprofile"
	"tester-harness/internal/osint"
	"tester-harness/internal/outcome/ledger"
	"tester-harness/internal/redact"
	"tester-harness/internal/report"
	"tester-harness/internal/retest"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/scheduler"
	"tester-harness/internal/secretvault"
	"tester-harness/internal/signoff"
	"tester-harness/internal/skills"
	"tester-harness/internal/ticket"
	"tester-harness/internal/toolapi"
	"tester-harness/internal/toolgateway"
)

type Harness struct {
	Server    *mcp.Server
	Scheduler *scheduler.Scheduler
	Metrics   http.Handler
	API       http.Handler
	Gateway   http.Handler
	Close     func()

	// The HTTP composition layer (cmd/harness) builds the combined inbound-auth
	// adapter from these: a presented th_ key is validated by KeyManager, its
	// role resolved to a tool-ACL via RoleToolsFor, and auth failures published
	// to Bus. Nil KeyManager (no Postgres) ⇒ shared-token auth only.
	KeyManager *execgate.APIKeyManager
	// RequireClientKey refuses the shared admin token on the agent endpoints
	// (/mcp, /tools/v1/): every agent must hold its own client key.
	RequireClientKey bool
	Bus              events.Bus
	RoleToolsFor     func(roleID string) []string
	// RolePostureFor resolves a role id to its opsec posture preset name (B2);
	// the inbound-auth adapter binds the resolved posture onto the request
	// context. Empty/unknown ⇒ no per-role posture.
	RolePostureFor func(roleID string) string

	// knowledgeSynced is closed once the startup knowledge-base sync finishes.
	knowledgeSynced <-chan struct{}
}

func Setup(ctx context.Context, cfgPath string) (*Harness, error) {

	log, err := zap.NewProduction()
	if err != nil {
		return nil, fmt.Errorf("init logger: %w", err)
	}
	if err := accountability.Verify(); err != nil {
		return nil, err
	}

	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, fmt.Errorf("load config %q: %w", cfgPath, err)
	}
	for _, w := range cfg.Warnings {
		log.Warn("Configuration file skipped", zap.String("problem", w))
	}
	proxyChain, err := egress.ParseEnv()
	if err != nil {
		return nil, err
	}

	dsn := cfg.Database.DSN
	if dsn == "" {
		dsn = os.Getenv("DATABASE_DSN")
	}
	pool, err := pgdb.New(ctx, dsn, log)
	if err != nil {
		return nil, fmt.Errorf("connect postgres: %w", err)
	}

	// The instance key signs what this instance asserts about its audit log.
	keyPath := instancekey.Path()
	instanceKey, generated, err := instancekey.Load(keyPath)
	if err != nil {
		pool.Close()
		return nil, err
	}
	if generated {
		log.Info("Generated the instance key", zap.String("key_id", instanceKey.ID), zap.String("path", keyPath))
	}

	// Self-cleaning persistence/beacon tests: the reaper guarantees teardown of
	// any artifact past its deadline, including after a restart. It runs for the
	// server's lifetime and is cancelled on Close.
	boxRunner := beaconRunner(cfg.Sandboxes)
	beaconEngine := beacontest.New(pgdb.NewPersistenceTests(pool), boxRunner, log)
	if prefix := opsecprofile.ConfiguredArtifactPrefix(); prefix != "" {
		if err := beaconEngine.SetArtifactPrefix(prefix); err != nil {
			log.Warn("ignoring invalid artifact naming prefix", zap.Error(err))
		}
	}
	bgCtx, bgCancel := context.WithCancel(context.Background())
	// The reaper is started below, once the activity bus exists, so every
	// teardown/reap is recorded in the audit log from the first sweep.
	// bgWork tracks background work that must stop before the pool closes.
	var bgWork sync.WaitGroup
	cleanup := func() { bgCancel(); bgWork.Wait(); pool.Close() }

	// The same redactor the executor uses for its logs. It masks tool arguments and
	// output before they are persisted or published on the activity bus (secrets
	// must never reach the database or the live feed, even though the raw result
	// still flows back to the MCP client intact).
	secretRedactor := redact.New(cfg.Security.Tools)

	// Every tool call is persisted (redacted) so executions and per-tool stats
	// survive restarts and back the read API.
	var mcpServer *mcp.Server
	if monitor := newExecMonitor(pgdb.NewToolExecutions(pool), secretRedactor); monitor != nil {
		mcpServer = mcp.NewServerWithStorage(log, monitor)
	} else {
		mcpServer = mcp.NewServer(log)
	}

	// One ActivityEvents store backs both the durable bus sink and the hash-chain
	// sealing loop started below.
	activityStore := pgdb.NewActivityEvents(pool)
	activityStore.SetInstanceKey(instanceKey.Public)
	bus := eventsBus(activityStore, log)

	// Now that the bus exists, give it to the beacon engine and start the
	// reaper: deploy/teardown/reap/failure are recorded in the hash-chained log.
	beaconEngine.SetBus(bus)
	artifactStore := pgdb.NewCreatedArtifacts(pool)
	artifactStore.SetAudit(publisher(bus))
	artifactSvc := artifactledger.NewService(artifactStore, artifactledger.Runner(boxRunner), log)
	beaconEngine.SetLedger(artifactSvc)
	secretStore := pgdb.NewCapturedSecrets(pool)
	secretStore.SetAudit(publisher(bus))
	secretVault, err := secretvault.New(secretStore, instanceKey.DeriveKey("captured-secrets:v1"), instanceKey.ID, log)
	if err != nil {
		cleanup()
		return nil, err
	}
	go beaconEngine.Reap(bgCtx)

	// The canary listener makes beacon proof evidence-based: it receives the
	// benign callbacks beacon tests make, so "proven" means an observed
	// callback. Off by default — it runs only where the operator points it.
	if addr := strings.TrimSpace(os.Getenv("HARNESS_CANARY_LISTEN")); addr != "" {
		canaryListener := canary.New()
		beaconEngine.SetCanary(canaryListener)
		canarySrv := &http.Server{Addr: addr, Handler: canaryListener, ReadHeaderTimeout: 10 * time.Second}
		bgWork.Add(1)
		go func() {
			defer bgWork.Done()
			if err := canarySrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Error("canary listener stopped", zap.Error(err))
			}
		}()
		go func() {
			<-bgCtx.Done()
			shutCtx, cancel := context.WithTimeout(context.WithoutCancel(bgCtx), 5*time.Second)
			defer cancel()
			_ = canarySrv.Shutdown(shutCtx)
		}()
		log.Info("canary listener on", zap.String("addr", addr))
	}

	// Server-side alerting: a dispatcher fans matching activity events out to
	// configured webhooks, and an anomaly detector emits anomaly events on
	// tool-call rate spikes or scope-violation clusters. Both are non-blocking
	// bus subscribers that run for the server's lifetime.
	// Every outbound connection the harness process makes goes through one
	// egress governor; each refusal is recorded on the activity log.
	egressGov := egress.New(egress.Config{
		FeedHosts: splitList(os.Getenv("HARNESS_EGRESS_FEED_HOSTS")),
		OnDenied:  func(d egress.Denial) { publishDurable(context.Background(), bus, egressDeniedEvent(d)) },
		Proxies:   proxyChain,
	})
	if proxyChain.Enabled() {
		log.Info("Operator egress proxy chain active", zap.String("chain", proxyChain.String()))
	}

	// The issue trackers findings can be filed to are checked now, so a
	// misconfigured one stops the harness instead of failing a filing.
	trackers, err := ticket.New(cfg.Trackers, egressGov)
	if err == nil {
		err = checkConsoleURL(cfg.ConsoleURL)
	}
	if err != nil {
		cleanup()
		return nil, err
	}
	for _, t := range trackers {
		log.Info("Ticket tracker configured", zap.String("name", t.Name()), zap.String("kind", t.Kind()))
	}

	alertWebhooks := pgdb.NewAlertWebhooks(pool)
	alertDispatcher := alerting.NewDispatcher(bus, alertWebhooks, alerting.Config{Egress: egressGov}, log)
	go alertDispatcher.Run(bgCtx)
	go alerting.NewAnomalyDetector(bus, alerting.AnomalyConfig{}, log).Run(bgCtx)
	go assetPriority{store: pgdb.NewFindingPriority(pool), bus: bus, log: log}.run(bgCtx)
	if cveMatches := pgdb.NewCVEMatches(pool); cveMatches != nil {
		go cveCorrelation{matches: cveMatches, bus: bus, log: log}.run(bgCtx)
	}

	// Seal the activity hash-chain in the background so the audit view reflects
	// real tamper-evidence instead of an ever-growing tail of unsealed rows.
	// SealChain reads the chain head from the DB (restart-safe), so on shutdown
	// the loop simply returns and the next boot seals any tail it left.
	// Each pass is followed by a signed checkpoint of the head, when it is due,
	// and by handing undelivered checkpoints to the witnesses.
	if activityStore != nil {
		cp := checkpointer{store: activityStore, signer: instanceKey, every: resolveCheckpointInterval(), log: log}
		witness := &checkpointWitness{store: activityStore, log: log, deliver: alertDispatcher.DeliverCheckpoint,
			ready: func() bool { return alertDispatcher.Subscribed(alerting.KindChainCheckpoint) }}
		go sealChainLoop(bgCtx, activityStore, resolveSealInterval(), log, func(ctx context.Context) {
			cp.write(ctx)
			witness.run(ctx)
		})
	}

	evidenceStore, evErr := evidence.New(
		envString("EVIDENCE_DIR", "data/evidence"),
		evidence.DefaultMaxBlobBytes,
		secretRedactor,
		log,
	)
	if evErr != nil {
		log.Warn("evidence store unavailable; tool output will not be persisted as evidence", zap.Error(evErr))
		evidenceStore = nil
	}

	// Evidence retention is off unless EVIDENCE_MAX_AGE or EVIDENCE_MAX_BYTES
	// is set; a blob some row still cites is never pruned.
	if maxAge, maxBytes := envDuration("EVIDENCE_MAX_AGE", 0), int64(envInt("EVIDENCE_MAX_BYTES", 0)); evidenceStore != nil && (maxAge > 0 || maxBytes > 0) {
		go evidenceRetentionLoop(bgCtx, evidenceStore, pgdb.NewEvidenceIndex(pool), maxAge, maxBytes, time.Hour, log)
	}

	// Every finished, engagement-bound tool call stores its redacted output as
	// evidence and is recorded in tool_runs, so findings can link to the runs
	// that produced them.
	toolRuns := pgdb.NewToolRuns(pool)
	detections := pgdb.NewDetectionResults(pool)
	observations := pgdb.NewTechniqueObservations(pool)
	detectionPacks := pgdb.NewDetectionPacks(pool)
	probeResults := pgdb.NewProtocolProbeResults(pool)
	recordToolRun := builtin.ToolRunObserver(evidenceStore, toolRuns, probeResults, secretRedactor, log)

	// Bridge tool executions onto the activity bus so the live feed shows the
	// running -> completed/failed lifecycle of every tool call (the running and
	// terminal events share the execution ID, so a UI can update in place).
	stops := newStopTracker(bus)
	// Set once the engagement sandboxes exist, before any call runs.
	var ingestCapture *captureIngest
	mcpServer.SetExecObserver(func(info toolapi.ExecInfo) {
		if info.Exec == nil {
			return
		}
		if !info.Admitted {
			bus.Publish(toolCallEvent(info, secretRedactor))
		}
		recordToolRun(info)
		ingestCapture.observe(info)
		stops.observe(info)
	})
	mcpServer.SetAdmission(admission(bus, secretRedactor))

	vantageArtifacts := pgdb.NewVantageArtifacts(pool)
	vantageArtifacts.SetAudit(publisher(bus))
	executor := execgate.NewExecutor(&cfg.Security, cfg.Sandbox, mcpServer, log)
	executor.SetRedactor(secretRedactor)
	executor.SetVantageArtifacts(vantageArtifacts)
	executor.SetRejectionObserver(scopeViolationObserver(bus))
	frameUntrusted := envBool("HARNESS_UNTRUSTED_BOUNDARY", true)
	executor.SetUntrustedBoundary(frameUntrusted)
	executor.SetRequireEngagement(true)
	executor.SetLocalTransportAllowed(cfg.Sandbox.AllowLocal || envBool("SANDBOX_ALLOW_LOCAL", false))
	// The operator's allow/ask/deny rules apply to every call under an engagement.
	interceptRules := pgdb.NewInterceptRules(pool)
	strictIntercept := interceptStrict(os.Getenv("INTERCEPT_FALLBACK"), log)
	if interceptRules != nil {
		executor.SetInterceptRules(interceptRules, strictIntercept)
	}
	mcpServer.SetUntrustedBoundary(frameUntrusted)
	// A session is pinned to the target of the engagement it binds; references
	// to other targets' engagements are refused (resolved against Postgres).
	if refs := pgdb.NewTargetRefs(pool); refs != nil {
		mcpServer.SetTargetRefResolver(refs.TargetIDs)
	}
	// Each engagement runs in its own sandbox container (#91).
	sandboxes := newEngagementSandboxes(cfg.Sandbox, log)
	var releaseSandbox, recycleSandbox func(context.Context, int64)
	if sandboxes != nil {
		mcpServer.SetSandboxRouter(sandboxes.router())
		releaseSandbox = sandboxes.release
		recycleSandbox = sandboxes.recycle
		// What a capturing engagement's proxy records becomes its evidence.
		if evidenceStore != nil {
			ingestCapture = &captureIngest{drain: sandboxes.drain, scope: engagementCapture(pgdb.NewEngagements(pool)),
				store: evidenceStore, index: pgdb.NewHTTPExchanges(pool), log: log}
			sandboxes.flush = ingestCapture.flush
		}
	}
	roes := pgdb.NewRoEs(pool)
	if roes != nil {
		executor.SetRoEClassPolicy(roes)
	}

	// Role-ACL and cross-target refusals reach the dashboard's security feed.
	mcpServer.SetToolACLObserver(toolACLObserver(bus))
	mcpServer.SetTargetPinObserver(targetPinObserver(bus))
	if evidenceStore != nil {
		executor.SetResultStorage(evidenceResults{runs: toolRuns, store: evidenceStore})
	}
	executor.RegisterTools(mcpServer)

	// Every held action takes one path (execgate.OperatorApproval) through this
	// store, which records it and its decision on the activity log.
	approvalsStore := pgdb.NewApprovals(pool)
	approvalsStore.SetTimeout(envDuration("APPROVAL_TIMEOUT", pgdb.DefaultApprovalTimeout))
	deviations := pgdb.NewDeviations(pool)
	approvalsStore.SetAudit(approvalAudit, publisher(bus))
	executor.SetApprovals(execgate.NewOperatorApproval(approvalsStore))
	if deviations != nil {
		executor.SetDeviations(deviations)
	}

	skillsManager := skills.NewManager(envString("SKILLS_DIR", "skills"), log)
	var skillStats builtin.SkillStatsStorage
	if s := pgdb.NewSkillStatsStore(pool); s != nil {
		skillStats = &skillStatsAdapter{store: s}
	}
	// The hot-reloadable capability layer: data-only overlays swapped into the
	// MCP server and skills manager only after an operator's signed adoption.
	capabilitySvc := capability.NewService(
		pgdb.NewCapabilityRevisions(pool),
		capability.NewRegistry(capabilityApplier(mcpServer, skillsManager, log)),
		bus,
	)

	var (
		knowledgeRetriever *knowledge.Retriever
		knowledgeManager   *knowledge.Manager
		knowledgeIndexer   *knowledge.Indexer
	)
	if cfg.Knowledge.Enabled {
		knowledgeRetriever, knowledgeManager, knowledgeIndexer = buildKnowledge(cfg, pool, egressGov, log)
	}
	// The knowledge base is synced in the background so startup isn't blocked;
	// search covers what has been indexed so far.
	knowledgeSynced := make(chan struct{})
	if knowledgeManager != nil {
		bgWork.Add(1)
		go func() {
			defer bgWork.Done()
			defer close(knowledgeSynced)
			syncKnowledge(bgCtx, knowledgeManager, knowledgeIndexer, log)
		}()
	} else {
		close(knowledgeSynced)
	}

	// The feed worker pulls the keyless public CVE feeds unconditionally. With
	// the knowledge base enabled it also pulls documentation pages, both the
	// defaults and any HARNESS_FEED_DOC_URLS extras. Every pull goes through
	// the egress governor's feed policy and records its provenance. Off by
	// default: it runs only when HARNESS_FEED_INTERVAL names a positive
	// interval.
	if interval := envDuration("HARNESS_FEED_INTERVAL", 0); interval > 0 {
		if os.Getenv("FEED_MAX_BYTES") != "" {
			log.Warn("FEED_MAX_BYTES is ignored; set HARNESS_FEED_MAX_BYTES instead")
		}
		worker := feeds.New(
			// The egress default (30 s) bounds one request end to end, which
			// deadline-fails the PyPI export (36.9 MiB compressed) on a slow
			// link; the archives need room.
			egressGov.FeedClient(egress.Purpose("feeds"), egress.Timeout(10*time.Minute)),
			feedSink{
				cves:    pgdb.NewCVEs(pool),
				intel:   pgdb.NewExploitIntel(pool),
				fetches: pgdb.NewFeedFetches(pool),
				kb:      pgdb.NewKnowledge(pool),
				indexer: knowledgeIndexer,
			},
			feedMaxBytes(),
			log,
		)
		// Documentation pages are collected only when the knowledge base
		// exists; CVE pulls stay unconditional.
		if cfg.Knowledge.Enabled {
			docs := append([]feeds.Source(nil), feeds.DefaultDocSources...)
			docs = append(docs, feedDocSources(os.Getenv("HARNESS_FEED_DOC_URLS"))...)
			worker = worker.WithDocs(docs)
		}
		bgWork.Add(1)
		go func() {
			defer bgWork.Done()
			worker.Run(bgCtx, interval)
		}()
		log.Info("feed worker on", zap.Duration("interval", interval))
	}

	// run_exploit and generate_payload resolve modules against the catalogue,
	// so it is imported from the sandbox's Metasploit install in the background.
	exploitCatalogue := pgdb.NewExploitCatalogue(pool)
	if exploitCatalogue != nil && sandbox.DeriveTransport(cfg.Sandbox) != sandbox.TransportLocal {
		bgWork.Add(1)
		go func() {
			defer bgWork.Done()
			if err := loadCatalogue(bgCtx, catalogue.NewSandboxSource(cfg.Sandbox), exploitCatalogue, log); err != nil {
				log.Warn("exploit catalogue not refreshed; keeping the stored copy", zap.Error(err))
			}
		}()
	}

	// The accountability floor is immutable: every engagement runs with signed
	// RoEs, a client authorization, operator signatures, per-key agent
	// attribution and a bound engagement, with no configuration path to turn
	// any of them off.
	// The self-improving loop is off by default: no adoption, ever, until the
	// operator turns it on.
	learningOn := envBool("HARNESS_LEARNING", false)
	// The settings every later act runs under: recorded at start, and in each
	// exported audit bundle.
	enforced := accountability.Settings()
	log.Info("accountability floor enforced", zap.Bool("immutable", accountability.Current().Immutable))
	publishDurable(ctx, bus, instanceStarted(enforced))
	// Methodology is data: seed the compiled defaults as version 1 of every
	// tunable surface before anything can propose a change to it.
	if err := pgdb.NewMethodology(pool).Seed(ctx, learning.DefaultSurfaces()); err != nil {
		pool.Close()
		return nil, fmt.Errorf("seed methodology: %w", err)
	}
	retestRuns := pgdb.NewRetestRuns(pool)
	if retestRuns != nil {
		interruptRetests(ctx, retestRuns, log)
	}

	engagements := pgdb.NewEngagements(pool)
	// Bound sessions re-read their engagement about once a second, so a
	// signature, hold, abort or scope change made elsewhere applies without a
	// reconnect. A finished engagement unbinds.
	if refresh := newBindingRefresh(engagements, mcpServer, bindingRefreshInterval(log), log); refresh != nil {
		bgWork.Add(1)
		go func() {
			defer bgWork.Done()
			refresh.run(bgCtx)
		}()
	}
	// The operator abort and the report read-through share the outcome ledger.
	outcomes := ledger.New(pool, engagements)
	engagements.SetOutcomes(outcomes)
	if sandboxes != nil {
		go sandboxes.reap(bgCtx, engagements)
		go sandboxes.watchEgress(bgCtx, bus, 30*time.Second)
	}
	authorizations := pgdb.NewAuthorizations(pool)
	reports := report.NewBuilder(engagements, toolRuns, authorizations)
	reports.SetRoEs(pgdb.NewRoEs(pool))
	reports.SetRetests(retestRuns)
	reports.SetPriority(pgdb.NewFindingPriority(pool))
	reports.SetEvidenceIndex(pgdb.NewEvidenceIndex(pool))
	reports.SetHTTPExchanges(pgdb.NewHTTPExchanges(pool))
	reports.SetCVEMatches(pgdb.NewCVEMatches(pool))
	reports.SetAttempts(pgdb.NewExploitAttempts(pool))
	reports.SetAssetClasses(pgdb.NewAssetClasses(pool))
	reports.SetDeviations(deviations)
	reports.SetCheckpoints(pgdb.NewCheckpoints(pool))
	reports.SetOutcomes(outcomes)
	reports.SetDetection(report.DetectionSources{
		Grid: grid.Stores{Campaign: pgdb.NewCampaignTechniques(pool), Attempts: pgdb.NewExploitAttempts(pool),
			Detections: detections, Observations: observations, Findings: engagements},
		Validations: pgdb.NewValidationRuns(pool), Jobs: pgdb.NewScheduledJobs(pool),
	})

	scheduledJobs := pgdb.NewScheduledJobs(pool)
	jobRuns := pgdb.NewJobRuns(pool)
	sweeper := discovery.New(mcpServer, pgdb.NewDiscoveredHosts(pool), engagements, bus, log)

	// Native OSINT: a passive sweep that chains the keyless recon tools and folds
	// results into a per-engagement research document. Mirrors the discovery
	// sweeper; drives the same gated executor via mcpServer.CallTool.
	osintAssets := pgdb.NewOSINTAssets(pool)
	researchNotes := pgdb.NewResearchNotes(pool)
	osintSweeper := osint.NewSweeper(mcpServer, osintAssets, pgdb.NewDiscoveredHosts(pool), researchNotes, engagements, bus, log)
	sched := scheduler.New(
		scheduledJobs,
		jobRuns,
		mcpServer,
		sweeper,
		bus,
		egressGov,
		log,
	)
	sched.SetEngagements(engagements)
	sched.SetValidationRuns(pgdb.NewValidationRuns(pool))

	// A retest re-runs findings' checks in its own engagement once its RoE is
	// signed; its exploit steps wait longer for an operator than a live call.
	var retests *retest.Service
	if retestRuns != nil {
		retests = &retest.Service{
			Runner: &retest.Runner{
				Call: mcpServer.CallTool, Recipes: pgdb.NewRetestRecipes(pool), Runs: retestRuns, Findings: engagements,
				ApprovalTimeout: envDuration("RETEST_APPROVAL_TIMEOUT", 24*time.Hour), Publish: bus.Publish, Log: log,
			},
			Runs: retestRuns, RoEs: roes, Engagements: engagements, Background: bgCtx,
		}
		go retestStarts{retests: retests, bus: bus, log: log}.run(bgCtx)
	}

	// roleToolsFor resolves a role id to its allowed-tools list; shared between
	// the builtin control-plane tools and the inbound-auth adapter (a client
	// key's role binds as the connection's default tool-ACL).
	roleToolsFor := func(roleID string) []string {
		if roleID == "" {
			return nil
		}
		return cfg.RoleTools(roleID)
	}
	rolePostureFor := func(roleID string) string {
		if roleID == "" {
			return ""
		}
		return cfg.RolePosture(roleID)
	}

	// Per-client API-key auth. The store + migration already exist; the manager
	// mints/validates th_ keys over it. A nil pool yields a disabled manager and
	// the server falls back to shared-token auth.
	apiKeys := pgdb.NewAPIKeys(pool)
	keyManager := execgate.NewAPIKeyManager(apiKeys, log)

	mcpSessions := pgdb.NewMCPSessions(pool)

	// Containment governor: optional low-and-slow pacing + a per-engagement
	// tool-call ceiling, enforced at the MCP tool-call choke point. Default-off
	// (zero config) so it changes nothing unless the operator opts in.
	// A global opsec posture (HARNESS_OPSEC) seeds the governor; the raw
	// HARNESS_PACE_* envs remain the fine-tuning override (each defaults to the
	// posture-seeded value, so an unset env keeps the preset and behavior
	// is preserved when HARNESS_OPSEC is unset).
	govCfg := governor.Config{}
	globalPosture, globalPostureSet := opsecprofile.ResolveGlobal()
	if globalPostureSet {
		govCfg = globalPosture.Governor
	}
	govCfg.MinInterval = envMillis("HARNESS_PACE_MIN_MS", int(govCfg.MinInterval/time.Millisecond))
	govCfg.Jitter = envMillis("HARNESS_PACE_JITTER_MS", int(govCfg.Jitter/time.Millisecond))
	govCfg.MaxCallsPerEngagement = envInt("HARNESS_MAX_CALLS_PER_ENGAGEMENT", govCfg.MaxCallsPerEngagement)

	gov := governor.New(govCfg, log)
	if activityStore != nil {
		seedGovernor(ctx, activityStore, gov, log)
	}
	// Always wire the pace gate and the per-call posture: even when the global
	// governor is disabled, a role/engagement posture can enable pacing for a
	// call. The gate is a cheap no-op when neither applies.
	mcpServer.SetPaceGate(gov.Gate)
	var opsecStore opsecLookup
	if engagements != nil {
		opsecStore = engagements
	}
	mcpServer.SetCallContext(postureContext(opsecStore, rolePostureFor, instanceKey.ID, log))
	if gov.Enabled() {
		log.Info("containment governor enabled",
			zap.Duration("min_interval", govCfg.MinInterval),
			zap.Duration("jitter", govCfg.Jitter),
			zap.Int("max_calls_per_engagement", govCfg.MaxCallsPerEngagement))
	}
	if globalPostureSet {
		log.Info("global opsec posture active (supersedes per-role)", zap.String("posture", globalPosture.Name))
	}

	// Persist the inbound MCP connection lifecycle: a durable mcp_sessions row +
	// connection_connected/disconnected activity events. This is what makes the
	// WebUI's session history and per-client-agent attribution real; without it
	// the live registry is the only record and nothing survives a disconnect.
	// Both callbacks are best-effort and never block the MCP handshake: the event
	// publish is non-blocking and the DB write runs in a short-lived goroutine.
	mcpServer.SetConnObserver(
		func(c *mcp.Connection) {
			info := c.Info()
			bus.Publish(events.ActivityEvent{
				Type:   events.TypeConnectionConnected,
				Source: events.SourceMCPExternal,
				ConnID: info.ID,
				Title:  info.ClientName,
				Payload: map[string]any{
					"client_name":    info.ClientName,
					"client_version": info.ClientVersion,
					"transport":      info.Transport,
					"remote_addr":    info.RemoteAddr,
					"client_key":     info.ClientKey,
				},
			})
			if mcpSessions != nil {
				go func() {
					wctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()
					if err := mcpSessions.Insert(wctx, pgdb.MCPSessionInsert{
						ID: info.ID, SessionID: info.SessionID, Transport: info.Transport,
						RemoteAddr: info.RemoteAddr, ClientName: info.ClientName, ClientVersion: info.ClientVersion,
						APIKeyID: apiKeyID(info.ClientKey),
					}); err != nil {
						log.Debug("persist mcp session failed", zap.Error(err))
					}
				}()
			}
		},
		func(c *mcp.Connection) {
			info := c.Info()
			bus.Publish(events.ActivityEvent{
				Type:    events.TypeConnectionDisconnected,
				Source:  events.SourceMCPExternal,
				ConnID:  info.ID,
				Title:   info.ClientName,
				Payload: map[string]any{"tool_calls": info.ToolCalls},
			})
			if mcpSessions != nil {
				go func() {
					wctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()
					if err := mcpSessions.Disconnect(wctx, info.ID, info.ToolCalls); err != nil {
						log.Debug("mark mcp session disconnected failed", zap.Error(err))
					}
				}()
			}
		},
	)

	builtin.RegisterAll(builtin.RegisterDeps{
		Server:         mcpServer,
		Pool:           pool,
		InterceptRules: interceptRules,
		Bus:            bus,
		Logger:         log,

		MCPSessions:      mcpSessions,
		Authorizations:   authorizations,
		Engagements:      engagements,
		ToolRuns:         toolRuns,
		BackendHealth:    pgdb.NewBackendHealthStore(pool),
		ExploitAttempts:  pgdb.NewExploitAttempts(pool),
		ExploitCatalogue: exploitCatalogue,
		DiscoveredHosts:  pgdb.NewDiscoveredHosts(pool),
		Approvals:        approvalsStore,
		PayloadArtifacts: pgdb.NewPayloadArtifacts(pool),
		ArtifactLedger:   artifactSvc,
		SecretVault:      secretVault,
		VantageArtifacts: vantageArtifacts,

		ScheduledJobs: scheduledJobs,
		JobRuns:       jobRuns,
		Scheduler:     sched,
		Sweeper:       sweeper,
		Retests:       retests,
		BeaconEngine:  beaconEngine,

		AlertWebhooks:   alertWebhooks,
		AlertDispatcher: alertDispatcher,

		Evidence:      evidenceStore,
		EvidenceIndex: pgdb.NewEvidenceIndex(pool),
		Reports:       reports,
		Redactor:      secretRedactor,
		OSINTSecrets:  osint.NewSecrets(),
		Egress:        egressGov,

		OSINTSweeper:  osintSweeper,
		OSINTAssets:   osintAssets,
		ResearchNotes: researchNotes,

		RoleToolsFor:    roleToolsFor,
		DefaultSandbox:  cfg.Sandbox,
		ReleaseSandbox:  releaseSandbox,
		ShellGate:       executor.GateShellCommand,
		Sandboxes:       cfg.Sandboxes,
		SaltPrefix:      cfg.Detection.Wazuh.SaltPrefix,
		Detections:      detections,
		Observations:    observations,
		Packs:           detectionPacks,
		DetectionSource: detectionSource(cfg, egressGov),
		SafeMode:        envBool("SAFE_MODE", false),
		LearningEnabled: learningOn,

		KnowledgeEnabled:   cfg.Knowledge.Enabled,
		KnowledgeRetriever: knowledgeRetriever,
		KnowledgeManager:   knowledgeManager,
		SkillsManager:      skillsManager,
		SkillStats:         skillStats,
		Capabilities:       capabilitySvc,
	})
	// Apply any active capability revisions so the runtime matches the store.
	if err := capabilitySvc.Load(bgCtx); err != nil {
		log.Error("Capability layer could not load active revisions", zap.Error(err))
	}
	// Every tool argument that references an engagement must be covered by the
	// session target pin; an uncovered one lets a pinned session reach another
	// target.
	if gaps := mcpServer.UncoveredEngagementRefs(); len(gaps) > 0 {
		log.Error("Tool arguments reference engagements but are not covered by the session target pin",
			zap.Strings("arguments", gaps))
	}

	metricsHandler := metrics.New(bus, pgdb.NewActivityEvents(pool), mcpServer, metricsLocation(), "dev", log)

	engagementControl := control.New(engagements, mcpServer, recycleSandbox, releaseSandbox, bus, log)
	if engagementControl != nil && (artifactSvc != nil || secretVault != nil) {
		engagementControl.SetCloseout(func(ctx context.Context, engagementID int64) (artifactledger.Report, error) {
			cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			defer cancel()
			var report artifactledger.Report
			var err error
			if artifactSvc != nil {
				report, err = artifactSvc.CloseOut(cctx, engagementID)
			}
			if secretVault != nil {
				if srep, serr := secretVault.DestroyAll(cctx, engagementID); serr != nil {
					err = errors.Join(err, serr)
				} else {
					log.Info("Captured-secret close-out after abort",
						zap.Int64("engagement_id", engagementID), zap.Int("destroyed", srep.Destroyed), zap.Int("outstanding", srep.Outstanding))
				}
			}
			return report, err
		})
	}
	engagementControl.OnStop(stops.requested)

	// Changes to who may sign are written with their records.
	operators := pgdb.NewOperators(pool)
	operators.SetAudit(publisher(bus))

	var retestAPI httpapi.Retests
	var retestReads httpapi.RetestReader
	if retests != nil {
		retestAPI, retestReads = retests, retestRuns
	}
	apiHandler := httpapi.New(httpapi.Deps{
		Engagements:           engagements,
		EngagementOutcomes:    outcomes,
		Retests:               retestAPI,
		RetestRuns:            retestReads,
		CVEs:                  pgdb.NewCVEs(pool),
		CVEMatches:            pgdb.NewCVEMatches(pool),
		ExploitIntel:          pgdb.NewExploitIntel(pool),
		CVEImportMaxBytes:     int64(envInt("CVE_IMPORT_MAX_BYTES", int(httpapi.DefaultCVEImportMaxBytes))),
		Priority:              pgdb.NewFindingPriority(pool),
		EvidenceIndex:         pgdb.NewEvidenceIndex(pool),
		HTTPExchanges:         pgdb.NewHTTPExchanges(pool),
		Evidence:              evidenceStore,
		Authorizations:        authorizations,
		Operators:             operators,
		Signoffs:              pgdb.NewSignoffs(pool),
		Activity:              activityStore,
		Detections:            detections,
		Observations:          observations,
		Packs:                 detectionPacks,
		GeneratedRules:        pgdb.NewGeneratedRules(pool),
		DetectionPackMaxBytes: int64(envInt("DETECTION_PACK_MAX_BYTES", int(httpapi.DefaultDetectionPackMaxBytes))),
		Attempts:              pgdb.NewExploitAttempts(pool),
		AttemptNotes:          pgdb.NewAttemptNotes(pool),
		Catalogue:             exploitCatalogue,
		Payloads:              pgdb.NewPayloadArtifacts(pool),
		PoCs:                  pgdb.NewPoCArtifacts(pool),
		Campaign:              pgdb.NewCampaignTechniques(pool),
		Report:                reports,
		Hosts:                 pgdb.NewDiscoveredHosts(pool),
		OSINTAssets:           osintAssets,
		Research:              researchNotes,
		Jobs:                  scheduledJobs,
		Validations:           pgdb.NewValidationRuns(pool),
		EvidenceEvents:        evidenceEvents(pool, evidenceStore),
		Beacons:               beaconEngine,
		JobRuns:               jobRuns,
		Bus:                   bus,
		Server:                mcpServer,
		Loc:                   metricsLocation(),
		Logger:                log,

		APIKeys:       apiKeys,
		KeyManager:    keyManager,
		AlertWebhooks: alertWebhooks,
		MCPSessions:   mcpSessions,

		InterceptRules:  interceptRules,
		InterceptStrict: strictIntercept,

		RoEs: roes,
		RoESigner: signoff.New(roes, mcpServer, recycleSandbox, bus,
			signoff.Policy{RequireAuthorization: true, RequireSignature: true}, log),

		RequireOperatorSignature: true,
		Approvals:                approvalsStore,
		Control:                  engagementControl,

		AssetClasses: pgdb.NewAssetClasses(pool),
		Checkpoints:  pgdb.NewCheckpoints(pool),

		Trackers:   trackers,
		Tickets:    pgdb.NewFindingTickets(pool),
		Redactor:   secretRedactor,
		ConsoleURL: cfg.ConsoleURL,

		InstanceKey:    instanceKey.Public,
		Exports:        pgdb.NewAuditExports(pool),
		InstanceSigner: instanceKey,
		Version:        harnessVersion(),
		ExportSettings: enforced,

		Terminal:      terminalWatcher(sandboxes, cfg.Sandbox, secretRedactor.MaskText),
		TerminalSends: pgdb.NewTerminalSends(pool),

		Capabilities:   capabilitySvc,
		Mitigations:    pgdb.NewMitigations(pool),
		Lessons:        pgdb.NewLessons(pool, learningOn),
		Methodology:    pgdb.NewMethodology(pool),
		Benchmarks:     pgdb.NewBenchmarkRuns(pool),
		BenchFacts:     pgdb.NewBenchmarkFacts(pool),
		BenchCatalogue: envString("HARNESS_BENCH_CATALOGUE", "benchmarks"),

		VantageArtifacts: vantageArtifacts,
		CreatedArtifacts: artifactStore,
		Secrets:          secretVault,
		VantageNames:     configuredVantages(cfg.Sandboxes),
		FootprintSeed:    instanceKey.ID,
		EgressChain:      proxyChain.String(),
	}).Handler()

	// Non-MCP protocol adapters (REST / OpenAPI / OpenAI-compatible), a third
	// caller of the gated executor. Mounted behind inbound-auth so a th_ key's
	// role ACL + posture bind onto the request context.
	gatewayHandler := toolgateway.New(mcpServer, engagements, approvalsStore, log).Handler()

	return &Harness{
		Server:           mcpServer,
		Scheduler:        sched,
		Metrics:          metricsHandler,
		API:              apiHandler,
		Gateway:          gatewayHandler,
		Close:            cleanup,
		KeyManager:       keyManager,
		RequireClientKey: true,
		Bus:              bus,
		RoleToolsFor:     roleToolsFor,
		RolePostureFor:   rolePostureFor,

		knowledgeSynced: knowledgeSynced,
	}, nil
}

// metricsLocation is the timezone for the "today" gauges; HARNESS_TZ overrides
// the default of the host's local time.
func metricsLocation() *time.Location {
	if tz := os.Getenv("HARNESS_TZ"); tz != "" {
		if loc, err := time.LoadLocation(tz); err == nil {
			return loc
		}
	}
	return time.Local
}

func eventsBus(store *pgdb.ActivityEvents, log *zap.Logger) events.Bus {
	// The durable sink persists every published event to activity_events, so the
	// audit hash-chain, analytics summary, and activity history reflect the live
	// feed. Without it (the previous `nil`) the bus fanned out to SSE subscribers
	// but nothing was durable — dashboards and the audit view read an empty table.
	var sink events.Sink
	if store != nil {
		sink = activitySink{store: store}
	}
	return events.NewMemBusWithDrain(sink, 200, events.DrainConfig{}, log)
}

// activitySink adapts the ActivityEvents store to the bus Sink/BatchSink
// interfaces. The drain prefers PersistBatch (events.bus:~232), falling back to
// Persist, so both are implemented.
type activitySink struct{ store *pgdb.ActivityEvents }

func (a activitySink) Persist(ctx context.Context, ev events.ActivityEvent) error {
	return a.store.Insert(ctx, pgdb.ActivityInsertOf(ev))
}

func (a activitySink) PersistBatch(ctx context.Context, evs []events.ActivityEvent) error {
	ins := make([]pgdb.ActivityEventInsert, len(evs))
	for i, ev := range evs {
		ins[i] = pgdb.ActivityInsertOf(ev)
	}
	return a.store.InsertBatch(ctx, ins)
}

// buildKnowledge returns a nil indexer when no embedding API key is
// configured: items are still loaded, but nothing is embedded or searchable.
func buildKnowledge(cfg *config.Config, pool *pgdb.Pool, gov *egress.Governor, log *zap.Logger) (*knowledge.Retriever, *knowledge.Manager, *knowledge.Indexer) {
	if pool == nil {
		return nil, nil, nil
	}
	kbStore := pgdb.NewKnowledge(pool)
	manager := knowledge.NewManager(kbStore, cfg.Knowledge.BasePath, log)

	if cfg.Knowledge.Embedding.APIKey == "" {
		cfg.Knowledge.Embedding.APIKey = cfg.OpenAI.APIKey
	}
	if cfg.Knowledge.Embedding.BaseURL == "" {
		cfg.Knowledge.Embedding.BaseURL = cfg.OpenAI.BaseURL
	}
	embedder := knowledge.NewEmbedder(&cfg.Knowledge, &cfg.OpenAI, log).WithEgress(gov)

	retrievalConfig := &knowledge.RetrievalConfig{
		TopK:                cfg.Knowledge.Retrieval.TopK,
		SimilarityThreshold: cfg.Knowledge.Retrieval.SimilarityThreshold,
		HybridWeight:        cfg.Knowledge.Retrieval.HybridWeight,
	}
	retriever := knowledge.NewRetriever(kbStore, embedder, retrievalConfig, log)
	if cfg.Knowledge.Embedding.APIKey == "" {
		log.Warn("knowledge: no embedding API key configured; items are loaded but not indexed, so search returns nothing")
		return retriever, manager, nil
	}
	return retriever, manager, knowledge.NewIndexer(kbStore, embedder, log)
}

// syncKnowledge loads the knowledge base directory and embeds new or changed
// items. Failures are logged; the server keeps serving.
func syncKnowledge(ctx context.Context, m *knowledge.Manager, idx *knowledge.Indexer, log *zap.Logger) {
	res, err := knowledge.Sync(ctx, m, idx)
	fields := []zap.Field{
		zap.Int("changed", res.Changed), zap.Int("removed", res.Removed),
		zap.Int("indexed", res.Indexed), zap.Int("failed", res.Failed),
	}
	if err != nil {
		log.Warn("knowledge: sync incomplete", append(fields, zap.Error(err))...)
		return
	}
	log.Info("knowledge: sync complete", fields...)
}

type skillStatsAdapter struct {
	store *pgdb.SkillStatsStore
}

func skillStatsCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 10*time.Second)
}

func (a *skillStatsAdapter) UpdateSkillStats(skillName string, totalCalls, successCalls, failedCalls int, lastCallTime *time.Time) error {
	ctx, cancel := skillStatsCtx()
	defer cancel()
	return a.store.UpdateSkillStats(ctx, skillName, totalCalls, successCalls, failedCalls, lastCallTime)
}

func (a *skillStatsAdapter) LoadSkillStats() (map[string]*builtin.SkillStats, error) {
	ctx, cancel := skillStatsCtx()
	defer cancel()
	dbStats, err := a.store.LoadSkillStats(ctx)
	if err != nil {
		return nil, err
	}
	result := make(map[string]*builtin.SkillStats, len(dbStats))
	for name, stat := range dbStats {
		result[name] = &builtin.SkillStats{
			SkillName:    stat.SkillName,
			TotalCalls:   stat.TotalCalls,
			SuccessCalls: stat.SuccessCalls,
			FailedCalls:  stat.FailedCalls,
			LastCallTime: stat.LastCallTime,
		}
	}
	return result, nil
}

func envString(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// interceptStrict reads INTERCEPT_FALLBACK: "ask" asks about every command
// no rule decides; "" or "high-risk" asks only about high-risk ones. Anything
// else is a typo and gets the stricter setting.
func interceptStrict(v string, log *zap.Logger) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "high-risk":
		return false
	case "ask":
		return true
	default:
		log.Warn("INTERCEPT_FALLBACK is not high-risk or ask; asking about every unmatched command", zap.String("value", v))
		return true
	}
}

func envBool(key string, def bool) bool {
	switch os.Getenv(key) {
	case "1", "true", "TRUE", "True", "yes", "on":
		return true
	case "0", "false", "FALSE", "False", "no", "off":
		return false
	default:
		return def
	}
}

func envInt(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

// envDuration reads a Go duration ("90s", "10m") from the environment; an
// unset, malformed or non-positive value keeps def.
func envDuration(key string, def time.Duration) time.Duration {
	if d, err := time.ParseDuration(strings.TrimSpace(os.Getenv(key))); err == nil && d > 0 {
		return d
	}
	return def
}

// envMillis reads an integer millisecond env value as a time.Duration.
func envMillis(key string, def int) time.Duration {
	return time.Duration(envInt(key, def)) * time.Millisecond
}

// execOutputSnippet returns a redacted, length-capped view of what a finished
// tool execution produced — its result text on success, or its error string on
// failure. It is for display on the activity feed only; the full, unredacted
// result still goes back to the MCP client through the normal path. A nil
// redactor is tolerated (snippet passes through unmasked) so the helper stays
// usable in tests.
// toolCallEvent is the activity event for one state of a tool call. A call
// under signed Rules of Engagement names the version it was admitted under, so
// its sealed audit row commits to the sign-off that authorized it.
func toolCallEvent(info toolapi.ExecInfo, r *redact.Redactor) events.ActivityEvent {
	ev := events.ActivityEvent{
		ID:           info.Exec.ID,
		Type:         events.TypeToolCall,
		Source:       info.Source,
		ConnID:       info.ConnID,
		ToolName:     info.Exec.ToolName,
		Status:       info.Exec.Status,
		EngagementID: info.EngagementID,
		TargetID:     info.TargetID,
	}
	payload := map[string]any{}
	if info.Exec.EndTime != nil {
		ev.DurationMS = info.Exec.Duration.Milliseconds()
		// A redacted, truncated snippet of what the tool produced, so the feed
		// can show output on demand. It reads an already-finished result.
		if snip := execOutputSnippet(info.Exec, r); snip != "" {
			payload["output"] = snip
		}
	}
	addRoE(payload, sandbox.RoERef{RoEID: info.RoEID, SignoffID: info.SignoffID})
	if len(payload) > 0 {
		ev.Payload = payload
	}
	return ev
}

// addRoE names the Rules of Engagement an action ran under, when any are in
// force.
func addRoE(payload map[string]any, roe sandbox.RoERef) {
	if roe.RoEID != 0 {
		payload[events.PayloadRoEID] = roe.RoEID
	}
	if roe.SignoffID != 0 {
		payload[events.PayloadSignoffID] = roe.SignoffID
	}
}

func execOutputSnippet(exec *toolapi.ToolExecution, r *redact.Redactor) string {
	if exec == nil {
		return ""
	}
	var raw string
	if exec.Result != nil {
		var b strings.Builder
		for _, c := range exec.Result.Content {
			if c.Text == "" {
				continue
			}
			if b.Len() > 0 {
				b.WriteByte('\n')
			}
			b.WriteString(c.Text)
		}
		raw = b.String()
	}
	if strings.TrimSpace(raw) == "" {
		raw = exec.Error
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if r != nil {
		raw = r.MaskText(raw)
	}
	// Cap the snippet. Ranging over a string yields rune-start byte indices, so
	// slicing at one never splits a multibyte sequence.
	const maxRunes = 4000
	n := 0
	for i := range raw {
		if n == maxRunes {
			return raw[:i] + "\n… (truncated)"
		}
		n++
	}
	return raw
}

// beaconRunner executes a persistence-test command on an operator-declared
// sandbox via the sandbox transport. Only boxes present in the config map can be
// reached — the authorization boundary for where a test may be planted.
func beaconRunner(sandboxes map[string]sandbox.Config) beacontest.Runner {
	return func(ctx context.Context, box, cmd string) (string, error) {
		cfg, ok := sandboxes[box]
		if !ok {
			return "", fmt.Errorf("unknown box %q (not an operator-declared sandbox)", box)
		}
		// The interpreter follows the box's declared OS: windows techniques are
		// cmd.exe command lines, Linux/macOS ones are POSIX shell. The OS gate
		// guarantees a technique is only planted on a box of its own OS.
		out, err := sandbox.ShellCommand(ctx, cfg, beacontest.Interpreter(cfg.OS), cmd, "").CombinedOutput()
		return string(out), err
	}
}

// detectionSource returns the SIEM used to adjudicate exploit attempts, or nil
// when none is configured. Wazuh credentials come from the WAZUH_* environment.
func detectionSource(cfg *config.Config, g *egress.Governor) detection.Source {
	if !cfg.Detection.Wazuh.Enabled {
		return nil
	}
	return detection.NewWazuh(detection.NewSecrets(), nil).WithEgress(g)
}

// egressDeniedEvent records an outbound connection the egress governor
// refused.
func egressDeniedEvent(d egress.Denial) events.ActivityEvent {
	return events.ActivityEvent{
		Type:     events.TypeEgressDenied,
		Source:   events.SourceSystem,
		Status:   "denied",
		Severity: "medium",
		Title:    fmt.Sprintf("Outbound connection refused (%s policy): %s", d.Policy, d.Host),
		Payload:  map[string]any{"policy": string(d.Policy), "host": d.Host, "address": d.Address, "reason": d.Reason},
	}
}

// apiKeyID is the client key behind a connection's credential, or "" for the
// shared admin token and local stdio.
func apiKeyID(clientKey string) string {
	if id, ok := strings.CutPrefix(clientKey, "key:"); ok {
		return id
	}
	return ""
}

// checkConsoleURL refuses a console_url a ticket's reader could not follow
// back to the finding.
func checkConsoleURL(raw string) error {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("console_url %q: want the console's http or https address, such as https://harness.example.com/app/", raw)
	}
	return nil
}

// evidenceEvents reads an engagement's recorded evidence as detection events;
// nil without Postgres or an evidence store.
func evidenceEvents(pool *pgdb.Pool, store *evidence.Store) *detevents.Collector {
	if pool == nil || store == nil {
		return nil
	}
	return detevents.NewCollector(pgdb.NewHTTPExchanges(pool), store,
		detevents.Sources{Tests: pgdb.NewPersistenceTests(pool), Runs: pgdb.NewToolRuns(pool)})
}
