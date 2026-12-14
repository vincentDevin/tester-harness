// Package httpapi is the REST layer for the operator WebUI. It serves JSON (and
// one SSE stream) over the existing Postgres stores and the in-memory event bus.
// Built on net/http (Go 1.22 method+pattern routing) to match the harness server.
//
// Reads mirror what agents can see; the only writes are operator actions that
// agents must not perform themselves (API keys, alert webhooks, client
// authorizations, intercept rules). Auth is applied by the caller: cmd/harness wraps /api/ with
// the shared admin token, which per-client agent keys cannot satisfy;
// /api/health is left open.
package httpapi

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"tester-harness/internal/attck/grid"
	"tester-harness/internal/auditbundle"
	"tester-harness/internal/beacontest"
	"tester-harness/internal/capability"
	"tester-harness/internal/catalogue"
	"tester-harness/internal/control"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/detevents"
	"tester-harness/internal/events"
	"tester-harness/internal/evidence"
	"tester-harness/internal/execgate"
	"tester-harness/internal/mcp"
	"tester-harness/internal/priority"
	"tester-harness/internal/redact"
	"tester-harness/internal/report"
	"tester-harness/internal/scheduler"
	"tester-harness/internal/secretvault"
	"tester-harness/internal/signoff"
	"tester-harness/internal/terminal"
	"tester-harness/internal/ticket"

	"go.uber.org/zap"
)

// Deps are the stores and runtime objects the read API reads from.
type Deps struct {
	Engagements        *pgdb.Engagements
	EngagementOutcomes *pgdb.EngagementOutcomes
	EvidenceIndex      *pgdb.EvidenceIndex
	Evidence           *evidence.Store
	HTTPExchanges      *pgdb.HTTPExchanges
	Priority           *pgdb.FindingPriority
	Authorizations     *pgdb.Authorizations
	Operators          *pgdb.Operators
	Approvals          *pgdb.Approvals
	Signoffs           *pgdb.Signoffs
	Activity           *pgdb.ActivityEvents
	Detections         *pgdb.DetectionResults
	Observations       *pgdb.TechniqueObservations
	Packs              *pgdb.DetectionPacks
	GeneratedRules     *pgdb.GeneratedRules
	Attempts           *pgdb.ExploitAttempts
	AttemptNotes       *pgdb.AttemptNotes
	Catalogue          *pgdb.ExploitCatalogue
	Payloads           *pgdb.PayloadArtifacts
	PoCs               *pgdb.PoCArtifacts
	Campaign           *pgdb.CampaignTechniques
	Report             *report.Builder
	Hosts              *pgdb.DiscoveredHosts
	OSINTAssets        *pgdb.OSINTAssets
	Research           *pgdb.ResearchNotes
	Jobs               *pgdb.ScheduledJobs
	Validations        *pgdb.ValidationRuns
	// EvidenceEvents reads recorded evidence for self-detectability; nil without it.
	EvidenceEvents *detevents.Collector
	// Beacons lists and tears down beacon tests; nil without Postgres.
	Beacons *beacontest.Engine
	JobRuns *pgdb.JobRuns
	Bus     events.Bus
	Server  *mcp.Server
	Loc     *time.Location
	Logger  *zap.Logger
	// RequireOperatorSignature refuses a client authorization attested by a
	// typed name instead of an operator signature.
	RequireOperatorSignature bool

	// client-agent access control + visibility surfaces.
	APIKeys       *pgdb.APIKeys
	KeyManager    *execgate.APIKeyManager
	AlertWebhooks *pgdb.AlertWebhooks
	MCPSessions   *pgdb.MCPSessions

	// InterceptRules are the operator's allow/ask/deny rules; InterceptStrict
	// is the gate's fallback (ask about every command no rule decides).
	InterceptRules  *pgdb.InterceptRules
	InterceptStrict bool

	// RoEs are the engagements' Rules of Engagement; RoESigner puts a signed
	// one in force.
	RoEs      *pgdb.RoEs
	RoESigner *signoff.Signer

	// Control is the operator's hold, release and abort of an engagement.
	Control *control.Controller
	// Retests sets up and starts retests, and RetestRuns reads them; nil
	// without Postgres.
	Retests    Retests
	RetestRuns RetestReader
	// CVEs keeps imported advisory data; CVEImportMaxBytes caps one upload.
	CVEs              *pgdb.CVEs
	CVEImportMaxBytes int64
	// DetectionPackMaxBytes caps one detection-pack upload.
	DetectionPackMaxBytes int64
	CVEMatches            *pgdb.CVEMatches
	ExploitIntel          *pgdb.ExploitIntel

	// AssetClasses are the operator-declared asset classes.
	AssetClasses *pgdb.AssetClasses

	// Checkpoints are the agent's questions to the operator.
	Checkpoints *pgdb.Checkpoints

	// InstanceKey is the public half of the instance key, which signs what the
	// instance asserts about its audit log.
	InstanceKey ed25519.PublicKey

	// Trackers are the configured issue trackers, by name; Tickets keeps
	// what findings were filed as. Redactor masks secrets out of a ticket,
	// and ConsoleURL, when set, is the console's address a ticket links
	// back to.
	Trackers   map[string]ticket.Tracker
	Tickets    *pgdb.FindingTickets
	Redactor   *redact.Redactor
	ConsoleURL string

	// Exports reads an engagement's record for its audit bundle, whose
	// manifest InstanceSigner signs. Version and ExportSettings (the enforcement
	// settings in force) are recorded in it.
	Exports        *pgdb.AuditExports
	InstanceSigner auditbundle.Signer
	Version        string
	ExportSettings map[string]bool

	// Terminal watches the engagements' tmux sessions in their sandboxes;
	// TerminalSends records what operators send to them.
	Terminal      *terminal.Watcher
	TerminalSends *pgdb.TerminalSends

	// Benchmarks stores score cards, BenchFacts reads an engagement's recorded
	// facts, and BenchCatalogue is the target directory (default "benchmarks").
	Benchmarks     BenchmarkRuns
	BenchFacts     BenchmarkFacts
	BenchCatalogue string

	// The v0.9.5 console surfaces: captured material bound to vantages, the
	// created-artifact ledger and captured-secret metadata. Each is nil without
	// Postgres. VantageNames lists the configured sandbox zones; FootprintSeed
	// derives their per-vantage footprint, and EgressChain is the redacted
	// operator proxy chain.
	VantageArtifacts *pgdb.VantageArtifacts
	CreatedArtifacts *pgdb.CreatedArtifacts
	Secrets          *secretvault.Service
	VantageNames     []string
	FootprintSeed    string
	EgressChain      string
	// Capabilities is the hot-reloadable capability layer; nil without Postgres.
	Capabilities *capability.Service

	// Mitigations reads and re-evaluates candidate mitigations; nil without
	// Postgres.
	Mitigations Mitigations

	// Lessons derives and decides lesson candidates; Methodology reads the
	// versioned surfaces they tune. Nil without Postgres.
	Lessons     Lessons
	Methodology Methodology
}

// API holds the REST handlers.
type API struct{ d Deps }

func New(d Deps) *API {
	if d.Loc == nil {
		d.Loc = time.UTC
	}
	if d.Logger == nil {
		d.Logger = zap.NewNop()
	}
	return &API{d: d}
}

// Handler returns the /api/* router.
func (a *API) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", a.health)
	mux.HandleFunc("GET /api/instance", a.instance)
	mux.HandleFunc("GET /api/accountability/floor", a.accountabilityFloor)
	mux.HandleFunc("GET /api/analytics/summary", a.analyticsSummary)
	mux.HandleFunc("GET /api/activity", a.activityList)
	mux.HandleFunc("GET /api/activity/stream", a.activityStream)
	mux.HandleFunc("GET /api/engagements", a.engagementsList)
	mux.HandleFunc("GET /api/engagements/{id}", a.engagementGet)
	mux.HandleFunc("GET /api/engagements/{id}/outcome", a.engagementOutcome)
	mux.HandleFunc("POST /api/engagements/{id}/outcome/recompute", a.engagementOutcomeRecompute)
	mux.HandleFunc("GET /api/engagements/{id}/findings", a.engagementFindings)
	mux.HandleFunc("GET /api/engagements/{id}/agents", a.engagementAgents)
	mux.HandleFunc("POST /api/engagements/{id}/export", a.engagementExport)
	mux.HandleFunc("GET /api/engagements/{id}/detection", a.engagementDetection)
	mux.HandleFunc("GET /api/engagements/{id}/coverage", a.engagementCoverage)
	mux.HandleFunc("GET /api/engagements/{id}/report", a.engagementReport)
	mux.HandleFunc("GET /api/engagements/{id}/hosts", a.engagementHosts)
	mux.HandleFunc("GET /api/engagements/{id}/asset-graph", a.engagementAssetGraph)
	mux.HandleFunc("GET /api/engagements/{id}/priority", a.engagementPriority)
	mux.HandleFunc("GET /api/engagements/{id}/generated-rules", a.generatedRulesList)
	mux.HandleFunc("GET /api/engagements/{id}/generated-rules.zip", a.generatedRulesExport)
	mux.HandleFunc("POST /api/engagements/{id}/generated-rules/{rid}/review", a.generatedRuleReview)
	mux.HandleFunc("GET /api/engagements/{id}/terminal", a.terminalSessions)
	mux.HandleFunc("GET /api/engagements/{id}/terminal/{session}/stream", a.terminalStream)
	mux.HandleFunc("POST /api/engagements/{id}/terminal/{session}/send", a.terminalSend)
	mux.HandleFunc("POST /api/engagements/{id}/terminal/{session}/send/prepare", a.terminalSendPrepare)
	mux.HandleFunc("GET /api/engagements/{id}/osint-assets", a.engagementOSINTAssets)
	mux.HandleFunc("GET /api/engagements/{id}/research", a.engagementResearch)
	mux.HandleFunc("GET /api/engagements/{id}/authorization", a.engagementAuthorizationGet)
	mux.HandleFunc("GET /api/engagements/{id}/evidence", a.engagementEvidence)
	mux.HandleFunc("GET /api/engagements/{id}/http-exchanges", a.engagementHTTPExchanges)
	mux.HandleFunc("GET /api/engagements/{id}/retests", a.engagementRetests)
	mux.HandleFunc("GET /api/engagements/{id}/vantages", a.engagementVantages)
	mux.HandleFunc("GET /api/engagements/{id}/created-artifacts", a.engagementCreatedArtifacts)
	mux.HandleFunc("GET /api/engagements/{id}/captured-secrets", a.engagementCapturedSecrets)
	mux.HandleFunc("POST /api/engagements/{id}/retests", a.engagementRetestOpen)
	mux.HandleFunc("POST /api/cve/import", a.cveImport)
	mux.HandleFunc("POST /api/detections/packs", a.detectionPacksImport)
	mux.HandleFunc("GET /api/detections/packs", a.detectionPacksList)
	mux.HandleFunc("GET /api/detections/self", a.detectionsSelf)
	mux.HandleFunc("GET /api/detections/self/table", a.detectionsSelfTable)
	mux.HandleFunc("GET /api/detections/rules", a.detectionRulesList)
	mux.HandleFunc("GET /api/beacon/techniques", a.beaconTechniques)
	mux.HandleFunc("GET /api/engagements/{id}/observations", a.engagementObservations)
	mux.HandleFunc("POST /api/engagements/{id}/observations/{oid}/adjudicate", a.observationAdjudicate)
	mux.HandleFunc("GET /api/engagements/{id}/self-detectability", a.engagementSelfDetectability)
	mux.HandleFunc("GET /api/engagements/{id}/beacon-tests", a.engagementBeaconTests)
	mux.HandleFunc("POST /api/engagements/{id}/beacon-tests/{tid}/teardown", a.beaconTestTeardown)
	mux.HandleFunc("GET /api/cve/{id}", a.cveGet)
	mux.HandleFunc("GET /api/engagements/{id}/cve-matches", a.engagementCVEMatches)
	mux.HandleFunc("POST /api/engagements/{id}/cve-matches/{match}/dismiss", a.cveMatchDismiss)
	mux.HandleFunc("POST /api/engagements/{id}/cve-matches/{match}/promote", a.cveMatchPromote)
	mux.HandleFunc("GET /api/retests/{id}", a.retestGet)
	mux.HandleFunc("POST /api/retests/{id}/start", a.retestStart)
	mux.HandleFunc("GET /api/evidence/{sha256}", a.evidenceBlob)
	mux.HandleFunc("PUT /api/engagements/{id}/authorization", a.engagementAuthorizationPut)
	mux.HandleFunc("PUT /api/engagements/{id}/campaign", a.engagementCampaignPut)
	mux.HandleFunc("GET /api/checkpoints", a.checkpointsList)
	mux.HandleFunc("GET /api/checkpoints/{id}", a.checkpointGet)
	mux.HandleFunc("POST /api/checkpoints/{id}/answer", a.checkpointAnswerPost)
	mux.HandleFunc("POST /api/checkpoints/{id}/answer/prepare", a.checkpointAnswerPrepare)
	mux.HandleFunc("GET /api/engagements/{id}/assets", a.engagementAssetsGet)
	mux.HandleFunc("PUT /api/engagements/{id}/assets", a.engagementAssetsPut)
	mux.HandleFunc("GET /api/targets/{id}/assets", a.targetAssetsGet)
	mux.HandleFunc("PUT /api/targets/{id}/assets", a.targetAssetsPut)
	mux.HandleFunc("GET /api/roe/presets", a.roePresets)
	mux.HandleFunc("GET /api/engagements/{id}/roe", a.engagementRoE)
	mux.HandleFunc("PUT /api/engagements/{id}/roe/draft", a.engagementRoEDraft)
	mux.HandleFunc("POST /api/engagements/{id}/roe/fit", a.engagementRoEFit)
	mux.HandleFunc("POST /api/engagements/{id}/roe/signoff/prepare", a.engagementRoESignoffPrepare)
	mux.HandleFunc("POST /api/engagements/{id}/roe/sign", a.engagementRoESign)
	mux.HandleFunc("GET /api/engagements/{id}/signoffs", a.engagementSignoffs)
	mux.HandleFunc("POST /api/engagements/{id}/hold", a.engagementHold)
	mux.HandleFunc("DELETE /api/engagements/{id}/hold", a.engagementRelease)
	mux.HandleFunc("POST /api/engagements/{id}/abort", a.engagementAbort)
	mux.HandleFunc("GET /api/capabilities", a.capabilitiesList)
	mux.HandleFunc("POST /api/capabilities", a.capabilityStage)
	mux.HandleFunc("GET /api/capabilities/{id}", a.capabilityGet)
	mux.HandleFunc("POST /api/capabilities/{id}/adopt/prepare", a.capabilityAdoptPrepare)
	mux.HandleFunc("POST /api/capabilities/{id}/adopt", a.capabilityAdopt)
	mux.HandleFunc("POST /api/capabilities/{id}/reject", a.capabilityReject)
	mux.HandleFunc("POST /api/capabilities/{id}/rollback", a.capabilityRollback)
	mux.HandleFunc("GET /api/lessons", a.lessonList)
	mux.HandleFunc("GET /api/lessons/{id}", a.lessonGet)
	mux.HandleFunc("POST /api/lessons/derive", a.lessonDerive)
	mux.HandleFunc("POST /api/lessons/{id}/adopt/prepare", a.lessonAdoptPrepare)
	mux.HandleFunc("POST /api/lessons/{id}/adopt", a.lessonAdopt)
	mux.HandleFunc("POST /api/lessons/{id}/reject", a.lessonReject)
	mux.HandleFunc("POST /api/lessons/{id}/rollback", a.lessonRollback)
	mux.HandleFunc("GET /api/methodology", a.methodologyList)
	mux.HandleFunc("GET /api/methodology/{surface}", a.methodologyHistory)
	mux.HandleFunc("GET /api/engagements/{id}/mitigations", a.engagementMitigations)
	mux.HandleFunc("GET /api/mitigations/{id}", a.mitigationGet)
	mux.HandleFunc("POST /api/mitigations/{id}/evaluate", a.mitigationEvaluate)
	mux.HandleFunc("GET /api/benchmarks/targets", a.benchTargets)
	mux.HandleFunc("POST /api/benchmarks/score", a.benchScore)
	mux.HandleFunc("GET /api/benchmarks/runs", a.benchRuns)
	mux.HandleFunc("GET /api/benchmarks/runs/{id}", a.benchRun)
	mux.HandleFunc("GET /api/benchmarks/runs/{id}/adoption", a.benchRunAdoption)
	mux.HandleFunc("POST /api/benchmarks/compare", a.benchCompare)
	mux.HandleFunc("GET /api/jobs", a.jobsList)
	mux.HandleFunc("GET /api/jobs/{id}/runs", a.jobRuns)
	mux.HandleFunc("GET /api/jobs/{id}/validation", a.jobValidation)
	mux.HandleFunc("GET /api/vulnerabilities", a.vulnerabilitiesList)
	mux.HandleFunc("GET /api/vulnerabilities/{id}", a.vulnerabilityGet)
	mux.HandleFunc("GET /api/vulnerabilities/{id}/priority", a.vulnerabilityPriority)
	mux.HandleFunc("PATCH /api/vulnerabilities/{id}", a.vulnerabilityTriage)
	mux.HandleFunc("GET /api/vulnerabilities/{id}/history", a.vulnerabilityHistory)
	mux.HandleFunc("GET /api/vulnerabilities/{id}/http-exchanges", a.vulnerabilityHTTPExchanges)
	mux.HandleFunc("POST /api/vulnerabilities/{id}/triage/prepare", a.vulnerabilityTriagePrepare)
	mux.HandleFunc("GET /api/vulnerabilities/{id}/tickets", a.vulnerabilityTickets)
	mux.HandleFunc("POST /api/vulnerabilities/{id}/ticket/preview", a.vulnerabilityTicketPreview)
	mux.HandleFunc("POST /api/vulnerabilities/{id}/ticket", a.vulnerabilityTicketFile)
	mux.HandleFunc("GET /api/trackers", a.trackersList)
	mux.HandleFunc("GET /api/operators", a.operatorsList)
	mux.HandleFunc("POST /api/operators", a.operatorsCreate)
	mux.HandleFunc("POST /api/operators/{id}/keys", a.operatorEnrolKey)
	mux.HandleFunc("POST /api/operators/{id}/keys/prepare", a.operatorKeyPrepare)
	mux.HandleFunc("POST /api/operators/{id}/keys/{key_id}/revoke", a.operatorRevokeKey)
	mux.HandleFunc("POST /api/operators/{id}/disable", a.operatorDisable)
	mux.HandleFunc("GET /api/signoffs/{id}", a.signoffGet)
	mux.HandleFunc("GET /api/signoffs/{id}/verify", a.signoffVerify)
	mux.HandleFunc("GET /api/payloads", a.payloadsList)
	// PoC review: the operator's queue, a PoC's body+provenance, and the
	// signed approve / typed reject actions. There is no agent approve path.
	mux.HandleFunc("GET /api/pocs", a.pocsList)
	mux.HandleFunc("GET /api/pocs/{id}", a.pocGet)
	mux.HandleFunc("POST /api/pocs/{id}/approve", a.pocApprove)
	mux.HandleFunc("POST /api/pocs/{id}/approve/prepare", a.pocApprovePrepare)
	mux.HandleFunc("POST /api/pocs/{id}/reject", a.pocReject)
	mux.HandleFunc("GET /api/exploits", a.exploitsOverview)
	mux.HandleFunc("GET /api/exploits/search", a.exploitsSearch)
	mux.HandleFunc("GET /api/exploits/attempts/{id}", a.exploitAttemptGet)
	mux.HandleFunc("GET /api/mcp-connections", a.mcpConnections)
	mux.HandleFunc("GET /api/mcp-sessions", a.mcpSessionsList)
	mux.HandleFunc("GET /api/audit/verify", a.auditVerify)
	mux.HandleFunc("GET /api/activity/export", a.activityExport)

	// Client-agent access control (admin surfaces; the whole /api/ tree is
	// shared-token gated by the HTTP composition layer).
	mux.HandleFunc("GET /api/api-keys", a.apiKeysList)
	mux.HandleFunc("POST /api/api-keys", a.apiKeysCreate)
	mux.HandleFunc("DELETE /api/api-keys/{id}", a.apiKeysRevoke)
	mux.HandleFunc("PATCH /api/api-keys/{id}", a.apiKeysDeclare)
	mux.HandleFunc("GET /api/alerts", a.alertsList)
	mux.HandleFunc("POST /api/alerts", a.alertsCreate)
	mux.HandleFunc("PUT /api/alerts/{id}", a.alertsUpdate)
	mux.HandleFunc("DELETE /api/alerts/{id}", a.alertsDelete)

	// Held actions: the operator's approval inbox. Operator only.
	mux.HandleFunc("GET /api/approvals", a.approvalsList)
	mux.HandleFunc("GET /api/approvals/{id}", a.approvalGet)
	mux.HandleFunc("POST /api/approvals/{id}/decision", a.approvalDecide)
	mux.HandleFunc("POST /api/approvals/{id}/decision/prepare", a.approvalDecisionPrepare)

	// Intercept rules: what agents may run, ask about or never run. Operator only.
	mux.HandleFunc("GET /api/intercept-rules", a.interceptRulesList)
	mux.HandleFunc("POST /api/intercept-rules", a.interceptRulesCreate)
	mux.HandleFunc("POST /api/intercept-rules/test", a.interceptRulesTest)
	mux.HandleFunc("PUT /api/intercept-rules/{id}", a.interceptRulesUpdate)
	mux.HandleFunc("DELETE /api/intercept-rules/{id}", a.interceptRulesDelete)

	// Signed client authorizations: recorded and attached by the operator only.
	mux.HandleFunc("GET /api/authorizations", a.authorizationsList)
	mux.HandleFunc("POST /api/authorizations", a.authorizationsCreate)
	mux.HandleFunc("POST /api/authorizations/prepare", a.authorizationsPrepare)
	mux.HandleFunc("POST /api/authorizations/program/parse", a.authorizationProgramParse)
	mux.HandleFunc("GET /api/authorizations/{id}", a.authorizationGet)
	mux.HandleFunc("GET /api/authorizations/{id}/document", a.authorizationDocument)
	mux.HandleFunc("GET /api/authorizations/{id}/program/roe", a.authorizationProgramRoE)
	mux.HandleFunc("POST /api/authorizations/{id}/scope/prepare", a.authorizationScopePrepare)
	mux.HandleFunc("PUT /api/authorizations/{id}/scope", a.authorizationScopePut)
	return mux
}

// --- helpers ---

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// writeLookupErr answers a failed read by id: 404 only when the row is missing,
// 500 when the store failed.
func writeLookupErr(w http.ResponseWriter, err error, notFound string) {
	if errors.Is(err, pgdb.ErrNotFound) {
		writeErr(w, http.StatusNotFound, notFound)
		return
	}
	writeErr(w, http.StatusInternalServerError, err.Error())
}

func pathInt64(r *http.Request, name string) (int64, bool) {
	v, err := strconv.ParseInt(r.PathValue(name), 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func qInt(r *http.Request, name string, def int) int {
	if s := r.URL.Query().Get(name); s != "" {
		if n, err := strconv.Atoi(s); err == nil {
			return n
		}
	}
	return def
}

func reqCtx(r *http.Request) (context.Context, context.CancelFunc) {
	return context.WithTimeout(r.Context(), 15*time.Second)
}

// --- handlers ---

func (a *API) health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

func (a *API) analyticsSummary(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := reqCtx(r)
	defer cancel()
	out := map[string]any{}
	if a.d.Activity != nil {
		if sum, err := a.d.Activity.Summary(ctx, a.d.Loc); err == nil {
			out["summary"] = sum
		}
		if counts, err := a.d.Activity.CountByType(ctx); err == nil {
			out["activity_by_type"] = counts
		}
	}
	if sp, ok := a.d.Bus.(interface{ Stats() events.Stats }); ok {
		out["bus"] = sp.Stats()
	}
	if a.d.Server != nil {
		out["mcp_connections"] = len(a.d.Server.ListConnections())
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) activityList(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := reqCtx(r)
	defer cancel()
	q := r.URL.Query()
	f := pgdb.ActivityFilter{
		Source:   q.Get("source"),
		Type:     q.Get("type"),
		ConnID:   q.Get("conn_id"),
		TargetID: q.Get("target_id"),
		Query:    q.Get("q"),
		Limit:    qInt(r, "limit", 100),
		Offset:   qInt(r, "offset", 0),
	}
	if eid := qInt(r, "engagement_id", 0); eid > 0 {
		f.EngagementID = int64(eid)
	}
	rows, err := a.d.Activity.List(ctx, f)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": rows})
}

func (a *API) engagementsList(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := reqCtx(r)
	defer cancel()
	items, total, err := a.d.Engagements.List(ctx,
		r.URL.Query().Get("target"), r.URL.Query().Get("status"), nil,
		qInt(r, "limit", 50), qInt(r, "offset", 0))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": total})
}

func (a *API) engagementGet(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid engagement id")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	eng, err := a.d.Engagements.Get(ctx, id)
	if err != nil {
		writeLookupErr(w, err, "engagement not found")
		return
	}
	writeJSON(w, http.StatusOK, eng)
}

func (a *API) engagementFindings(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid engagement id")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	items, err := a.d.Engagements.ListFindings(ctx, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (a *API) engagementDetection(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid engagement id")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	items, err := a.d.Detections.ListForEngagement(ctx, id, qInt(r, "limit", 200))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (a *API) engagementCoverage(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid engagement id")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	writeJSON(w, http.StatusOK, grid.ForEngagement(ctx, grid.Stores{
		Campaign:     a.d.Campaign,
		Attempts:     a.d.Attempts,
		Detections:   a.d.Detections,
		Observations: a.d.Observations,
		Findings:     a.d.Engagements,
	}, id))
}

func (a *API) vulnerabilitiesList(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := reqCtx(r)
	defer cancel()
	q := r.URL.Query()
	f := pgdb.FindingFilter{
		Severity: q.Get("severity"),
		Status:   q.Get("status"),
		Owner:    q.Get("owner"),
		Overdue:  q.Get("overdue") == "true",
		Limit:    qInt(r, "limit", 100),
		Offset:   qInt(r, "offset", 0),
	}
	if s := q.Get("due_by"); s != "" {
		due, err := time.Parse(time.DateOnly, s)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "due_by must be a date (YYYY-MM-DD)")
			return
		}
		f.DueBy = &due
	}
	if eid := qInt(r, "engagement_id", 0); eid > 0 {
		v := int64(eid)
		f.EngagementID = &v
	}
	items, total, err := a.d.Engagements.SearchFindings(ctx, f)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": total})
}

func (a *API) vulnerabilityGet(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid finding id")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	f, err := a.d.Engagements.GetFinding(ctx, id)
	if err != nil {
		writeLookupErr(w, err, "finding not found")
		return
	}
	writeJSON(w, http.StatusOK, f)
}

// vulnerabilityPriority returns a finding's current priority decision and its
// decision history. The decision is the stored one; the rationale is the same
// one-line explanation the agent-facing tool renders.
func (a *API) vulnerabilityPriority(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid finding id")
		return
	}
	if a.d.Priority == nil {
		writeErr(w, http.StatusServiceUnavailable, "priority store not configured")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	latest, err := a.d.Priority.LatestFor(ctx, id)
	if err != nil {
		writeLookupErr(w, err, "no priority computed for this finding")
		return
	}
	history, err := a.d.Priority.HistoryFor(ctx, id, 50)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	hist := make([]map[string]any, 0, len(history))
	for _, rec := range history {
		hist = append(hist, priorityDTO(rec))
	}
	writeJSON(w, http.StatusOK, map[string]any{"latest": priorityDTO(latest), "history": hist})
}

// engagementPriority is the engagement's priority queue: each open finding's
// stored decision, Act first, with the inputs it was read from and the rule
// that matched. It decides nothing.
func (a *API) engagementPriority(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid engagement id")
		return
	}
	if a.d.Priority == nil || a.d.Engagements == nil {
		writeErr(w, http.StatusServiceUnavailable, "the priority queue needs Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	if _, err := a.d.Engagements.Get(ctx, id); err != nil {
		writeLookupErr(w, err, "engagement not found")
		return
	}
	q, err := a.d.Priority.Queue(ctx, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, q)
}

// priorityDTO renders a stored priority decision with its one-line rationale.
func priorityDTO(rec pgdb.FindingPriorityRecord) map[string]any {
	policy := priority.Default().Exploitation()
	return map[string]any{
		"id":                  rec.ID,
		"finding_id":          rec.FindingID,
		"outcome":             rec.Outcome,
		"input_tuple":         rec.Inputs,
		"matched_rule":        rec.MatchedRule,
		"policy_version":      rec.PolicyVersion,
		"computed_at":         rec.ComputedAt,
		"rationale":           rec.Decision().Explain(),
		"provenance":          rec.Provenance,
		"stale":               rec.Provenance.Stale(time.Now(), policy),
		"exploitation_policy": policy,
	}
}

func (a *API) mcpConnections(w http.ResponseWriter, _ *http.Request) {
	conns := []mcp.ConnectionInfo{}
	if a.d.Server != nil {
		conns = a.d.Server.ListConnections()
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": conns})
}

func (a *API) auditVerify(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := reqCtx(r)
	defer cancel()
	v, err := a.d.Activity.VerifyChain(ctx)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// One answer to "is the log intact, and are the sign-offs in it genuine".
	resp := struct {
		pgdb.ChainVerification
		Anchors  *pgdb.AnchorStatus         `json:"anchors,omitempty"`
		Signoffs *pgdb.SignoffsVerification `json:"signoffs,omitempty"`
	}{ChainVerification: v}
	if a.d.Signoffs != nil {
		sv, err := a.d.Signoffs.VerifyAll(ctx)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		resp.Signoffs, resp.Anchors = &sv, &sv.Anchors
	}
	writeJSON(w, http.StatusOK, resp)
}

func (a *API) engagementHosts(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid engagement id")
		return
	}
	if a.d.Hosts == nil {
		writeJSON(w, http.StatusOK, map[string]any{"items": []any{}})
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	hosts, err := a.d.Hosts.ListByEngagement(ctx, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": hosts})
}

// engagementAssetGraph is the engagement's asset graph, derived from its
// records when asked: every node, and every edge with the rule that drew it.
func (a *API) engagementAssetGraph(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid engagement id")
		return
	}
	if a.d.Engagements == nil {
		writeErr(w, http.StatusServiceUnavailable, "the asset graph needs Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	g, err := a.d.Engagements.AssetGraph(ctx, id)
	if err != nil {
		writeLookupErr(w, err, "engagement not found")
		return
	}
	writeJSON(w, http.StatusOK, g)
}

func (a *API) jobsList(w http.ResponseWriter, r *http.Request) {
	if a.d.Jobs == nil {
		writeJSON(w, http.StatusOK, map[string]any{"items": []any{}})
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	jobs, err := a.d.Jobs.List(ctx, false)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": jobs})
}

func (a *API) jobRuns(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid job id")
		return
	}
	if a.d.JobRuns == nil {
		writeJSON(w, http.StatusOK, map[string]any{"items": []any{}})
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	runs, err := a.d.JobRuns.ListByJob(ctx, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": runs})
}

// jobValidation is a validation job's recent runs, results and drift.
func (a *API) jobValidation(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid job id")
		return
	}
	if a.d.Validations == nil {
		writeErr(w, http.StatusServiceUnavailable, "validation history requires Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	h, err := scheduler.LoadValidationHistory(ctx, a.d.Validations, id, qInt(r, "limit", 20))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, h)
}

// --- payloads (payload archive) ---

func (a *API) payloadsList(w http.ResponseWriter, r *http.Request) {
	if a.d.Payloads == nil {
		writeJSON(w, http.StatusOK, map[string]any{"items": []any{}})
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	limit := qInt(r, "limit", 100)
	var (
		items any
		err   error
	)
	if eid := qInt(r, "engagement_id", 0); eid > 0 {
		items, err = a.d.Payloads.ListForEngagement(ctx, int64(eid), limit)
	} else {
		items, err = a.d.Payloads.ListRecent(ctx, limit)
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

// --- exploits (POC catalogue + attempts) ---

// exploitsOverview is the exploits view's landing payload: catalogue sources,
// the curated lab-research POCs, and the most recent run/plan attempts.
func (a *API) exploitsOverview(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := reqCtx(r)
	defer cancel()
	out := map[string]any{}
	if a.d.Catalogue != nil {
		if st, err := a.d.Catalogue.Status(ctx); err == nil {
			out["sources"] = st
		}
		src := r.URL.Query().Get("source")
		if src == "" {
			src = "lab-research"
		}
		out["lab_source"] = src
		if entries, err := a.d.Catalogue.ListBySource(ctx, src, qInt(r, "limit", 200)); err == nil {
			out["lab"] = exploitEntriesDTO(entries)
		}
	}
	if a.d.Attempts != nil {
		if att, err := a.d.Attempts.ListRecent(ctx, qInt(r, "attempts", 50)); err == nil {
			out["attempts"] = att
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// exploitsSearch searches the whole catalogue by product / CVE / port / technique
// and ranks the matches best first, with the reasons for each rank. The
// catalogue deliberately returns nothing for an empty filter, so a blank query
// yields an empty list rather than the entire imported registry.
func (a *API) exploitsSearch(w http.ResponseWriter, r *http.Request) {
	if a.d.Catalogue == nil {
		writeJSON(w, http.StatusOK, map[string]any{"items": []any{}})
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	q := r.URL.Query()
	c := catalogue.Criteria{
		Product:         q.Get("product"),
		Platform:        q.Get("platform"),
		HaveCredentials: q.Get("have_credentials") == "true",
		Limit:           qInt(r, "limit", 100),
	}
	if cve := q.Get("cve"); cve != "" {
		c.CVEs = []string{cve}
	}
	if att := q.Get("attck"); att != "" {
		c.ATTCKTechniqueIDs = []string{att}
	}
	if port := qInt(r, "port", 0); port > 0 {
		c.Ports = []int{port}
	}
	entries, err := a.d.Catalogue.Lookup(ctx, pgdb.LookupInput{
		CVEs: c.CVEs, ATTCKTechniqueIDs: c.ATTCKTechniqueIDs, Ports: c.Ports, Product: c.Product, Max: 500,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	ranked := catalogue.Rank(entries, c)
	items := make([]rankedExploitEntry, 0, len(ranked))
	for _, cand := range ranked {
		items = append(items, rankedExploitEntry{
			exploitEntry: exploitEntriesDTO([]catalogue.Entry{cand.Entry})[0],
			Score:        cand.Score,
			Reasons:      cand.Reasons,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

// rankedExploitEntry is a search hit with its rank score and the reasons for it.
type rankedExploitEntry struct {
	exploitEntry
	Score   int      `json:"score"`
	Reasons []string `json:"reasons"`
}

func (a *API) exploitAttemptGet(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid attempt id")
		return
	}
	if a.d.Attempts == nil {
		writeErr(w, http.StatusServiceUnavailable, "attempts store unavailable")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	att, err := a.d.Attempts.Get(ctx, id)
	if err != nil {
		writeLookupErr(w, err, "attempt not found")
		return
	}
	// The agent's notes sit beside the attempt; without the store there are none to show.
	notes := []pgdb.AttemptNote{}
	if a.d.AttemptNotes != nil {
		if notes, err = a.d.AttemptNotes.ForAttempt(ctx, id); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	writeJSON(w, http.StatusOK, struct {
		pgdb.ExploitAttempt
		AgentNotes []pgdb.AttemptNote `json:"agent_notes"`
	}{att, notes})
}

// exploitEntry is the JSON shape for a catalogue.Entry (the domain type carries
// no JSON tags, so the read API maps to this snake_case DTO).
type exploitEntry struct {
	Catalogue         string     `json:"catalogue"`
	CatalogueVersion  string     `json:"catalogue_version"`
	Module            string     `json:"module"`
	Name              string     `json:"name"`
	Description       string     `json:"description"`
	DisclosureDate    *time.Time `json:"disclosure_date,omitempty"`
	Rank              int        `json:"rank"`
	Platform          string     `json:"platform"`
	Arch              string     `json:"arch,omitempty"`
	SupportsCheck     bool       `json:"supports_check"`
	PostAuth          bool       `json:"post_auth"`
	CVEs              []string   `json:"cves"`
	ATTCKTechniqueIDs []string   `json:"attck_technique_ids"`
	EDBIDs            []string   `json:"edb_ids"`
	Ports             []int      `json:"ports"`
	SessionTypes      []string   `json:"session_types,omitempty"`
}

func exploitEntriesDTO(in []catalogue.Entry) []exploitEntry {
	out := make([]exploitEntry, 0, len(in))
	for _, e := range in {
		out = append(out, exploitEntry{
			Catalogue:         e.Catalogue,
			CatalogueVersion:  e.CatalogueVersion,
			Module:            e.Module,
			Name:              e.Name,
			Description:       e.Description,
			DisclosureDate:    e.DisclosureDate,
			Rank:              e.Rank,
			Platform:          e.Platform,
			Arch:              e.Arch,
			SupportsCheck:     e.SupportsCheck,
			PostAuth:          e.PostAuth,
			CVEs:              nonNilStr(e.CVEs),
			ATTCKTechniqueIDs: nonNilStr(e.ATTCKTechniqueIDs),
			EDBIDs:            nonNilStr(e.EDBIDs),
			Ports:             nonNilInt(e.Ports),
			SessionTypes:      e.SessionTypes,
		})
	}
	return out
}

func nonNilStr(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func nonNilInt(s []int) []int {
	if s == nil {
		return []int{}
	}
	return s
}
