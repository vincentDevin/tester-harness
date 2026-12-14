package scenario

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"tester-harness/internal/assetgraph"
	"tester-harness/internal/attck/grid"
	"tester-harness/internal/attest"
	"tester-harness/internal/catalogue"
	"tester-harness/internal/config"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/evidence"
	"tester-harness/internal/execgate"
	"tester-harness/internal/mcp"
	"tester-harness/internal/redact"
	"tester-harness/internal/report"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/signoff"
	"tester-harness/internal/toolapi"

	"go.uber.org/zap"
)

// Options tune a single run. The zero value is the intended configuration for
// a test; every field exists because a scenario occasionally needs to differ.
type Options struct {
	// Dir is where fixture scripts and the evidence store are written. Required:
	// a test passes t.TempDir() so everything is cleaned up with the test.
	Dir string
	// Logger defaults to a no-op. Pass a real one when debugging a scenario.
	Logger *zap.Logger
	// GeneratedAt is the report timestamp. Fixed rather than time.Now() because
	// the whole point is a byte-identical render; a wall clock in the output
	// would make the golden comparison meaningless.
	//
	// Defaults to a fixed instant, not to now.
	GeneratedAt time.Time
	// ApprovalTimeout is the gate deadline: how long a gated action waits for
	// a scripted operator who answers. Generous by default, because the answer
	// is written from another goroutine and must not lose a race against the
	// clock on a loaded machine; an answered request ends the wait as soon as
	// the decision lands, so the length costs nothing.
	ApprovalTimeout time.Duration
	// UnansweredExpiry is how soon a request the scenario leaves unanswered
	// expires, so the "nobody answers" path resolves inside a test's patience
	// without shortening the deadline for answered requests.
	UnansweredExpiry time.Duration
	// ApprovalPoll is the decision poll interval.
	ApprovalPoll time.Duration
}

// DefaultApprovalTimeout is the gate deadline scenarios run with. Wirings that
// build their own gates (a tool with a private approval timeout) should use it
// too, so every gate in a scenario gives an answering operator the same time.
const DefaultApprovalTimeout = 30 * time.Second

// defaultUnansweredExpiry is how soon a deliberately unanswered request expires.
const defaultUnansweredExpiry = 500 * time.Millisecond

// defaultGeneratedAt is an arbitrary fixed instant. Any constant would do; what
// matters is that it never comes from the clock.
var defaultGeneratedAt = time.Date(2026, 3, 15, 12, 0, 0, 0, time.UTC)

func (o Options) withDefaults() Options {
	if o.Logger == nil {
		o.Logger = zap.NewNop()
	}
	if o.GeneratedAt.IsZero() {
		o.GeneratedAt = defaultGeneratedAt
	}
	if o.ApprovalTimeout <= 0 {
		o.ApprovalTimeout = DefaultApprovalTimeout
	}
	if o.UnansweredExpiry <= 0 {
		o.UnansweredExpiry = defaultUnansweredExpiry
	}
	if o.ApprovalPoll <= 0 {
		o.ApprovalPoll = 25 * time.Millisecond
	}
	return o
}

// StepResult is what happened when one step ran.
type StepResult struct {
	Index int
	Tool  string
	// Text is the flattened tool result the agent would have seen.
	Text string
	// IsError reports whether the call came back as an error result — which is
	// how both a refusal and a failed tool present themselves.
	IsError bool
	// Err is a transport-level failure (tool not found, handler panic). Distinct
	// from IsError: one means "the system said no", the other means "the system
	// broke".
	Err error
}

// Result is everything a scenario produced, for the caller to assert on.
type Result struct {
	EngagementID int64
	Steps        []StepResult
	// Invocations is the argv of every fixture tool process that actually ran,
	// in order. Empty for a scenario in which everything was refused — which is
	// itself the assertion for such a scenario.
	Invocations [][]string
	// ToolRuns is what was persisted to harness.tool_runs, so a scenario can
	// assert on the DURABLE copy rather than on what the tool returned. The two
	// differ on purpose — the durable copy is redacted — and the difference is
	// exactly what a redaction scenario needs to see.
	ToolRuns []pgdb.ToolRun
	// Attempts is what landed in harness.exploit_attempts (C0).
	//
	// Surfaced from C0 onward even though nothing writes attempts yet: the path
	// that creates them is C2's gated execution, and wiring the assertion first
	// means C2 arrives with a scenario that can check its own work rather than
	// growing the harness at the same time.
	Attempts []pgdb.ExploitAttempt
	// Detections is what landed in harness.detection_results (D2). Empty
	// for most scenarios: adjudication is deliberately not agent-reachable, so
	// a scenario cannot produce one — which is itself the case D4's grid must
	// handle without inventing a coverage gap.
	Detections []pgdb.DetectionResult
	// Coverage is the D4 heatmap derived from what this scenario produced,
	// against the campaign set the scenario declared. Derived on read like
	// AssetGraph, so a scenario asserts the same function the API serves.
	Coverage grid.Grid
	// AssetGraph is the engagement's asset graph, read through the same
	// loader the API serves, so a scenario asserts what an operator sees.
	AssetGraph assetgraph.Graph
	// Payloads is what landed in harness.payload_artifacts (C4) — builds,
	// plans and refusals alike.
	Payloads []pgdb.PayloadArtifact
	// Approvals is every request the executor raised.
	Approvals []pgdb.ApprovalRequest
	// UnusedAnswers are scripted operator decisions never consumed.
	UnusedAnswers []ApprovalAnswer
	// Report is the built report, and Rendered its Markdown.
	Report   report.Report
	Rendered string
	// EvidenceDir is the blob store root, so a caller can assert what did and
	// did not reach disk.
	EvidenceDir string
	// Events is every activity event the scenario published, in order (D1).
	//
	// This is the surface the detection layer consumes — detection correlation reads the
	// technique-level events, not the tables — so a scenario asserts on it
	// directly rather than inferring it from the rows. It is also where a
	// redaction assertion belongs now that events can carry technique detail:
	// the durable row and the published event are two separate chances to leak.
	Events []events.ActivityEvent
}

// Run executes a scenario end to end and returns what it produced.
//
// The caller supplies the database pool and the internal/app wiring; everything
// else is constructed here so a scenario is self-contained and leaves nothing
// behind but the temp dir it was given.
func Run(ctx context.Context, sc Scenario, pool *pgdb.Pool, w Wiring, opts Options) (Result, error) {
	if err := sc.Validate(); err != nil {
		return Result{}, fmt.Errorf("scenario %q: %w", sc.Name, err)
	}
	if pool == nil {
		return Result{}, fmt.Errorf("scenario %q: a database pool is required", sc.Name)
	}
	if w == nil {
		return Result{}, fmt.Errorf("scenario %q: wiring is required — the harness must not supply its own evidence path", sc.Name)
	}
	opts = opts.withDefaults()
	if strings.TrimSpace(opts.Dir) == "" {
		return Result{}, fmt.Errorf("scenario %q: Options.Dir is required", sc.Name)
	}

	// --- fixtures --------------------------------------------------------
	fixtureDir := filepath.Join(opts.Dir, "tools")
	if err := mkdir(fixtureDir); err != nil {
		return Result{}, err
	}
	fixtures, toolCfgs, err := newFixtureTools(fixtureDir, sc)
	if err != nil {
		return Result{}, err
	}

	secCfg := &config.SecurityConfig{Tools: toolCfgs}
	redactor := redact.New(toolCfgs)

	evidenceDir := filepath.Join(opts.Dir, "evidence")
	evStore, err := evidence.New(evidenceDir, 0, redactor, opts.Logger)
	if err != nil {
		return Result{}, fmt.Errorf("scenario %q: evidence store: %w", sc.Name, err)
	}

	// --- stores + engagement --------------------------------------------
	engStore := pgdb.NewEngagements(pool)
	engStore.SetTargets(pgdb.NewTargets(pool))
	runsStore := pgdb.NewToolRuns(pool)
	approvalStore := pgdb.NewApprovals(pool)

	scopeJSON, err := json.Marshal(sc.Engagement.Scope)
	if err != nil {
		return Result{}, fmt.Errorf("scenario %q: encode scope: %w", sc.Name, err)
	}

	// B4 — the signed client authorization, created before the engagement so the
	// engagement can cite it. Scenarios that omit it produce an engagement with
	// none, which is the state C2 refuses to execute against.
	var authorizationID *int64
	if spec := sc.Engagement.Authorization; spec != nil {
		id, aerr := createScenarioAuthorization(ctx, pool, sc.Name, *spec)
		if aerr != nil {
			return Result{}, fmt.Errorf("scenario %q: %w", sc.Name, aerr)
		}
		authorizationID = id
	}

	status := ""
	if sc.Engagement.RoE != nil {
		status = pgdb.EngagementPlanned
	}
	eng, err := engStore.Start(ctx, pgdb.Engagement{
		Name:            orDefault(sc.Engagement.Name, sc.Name),
		Target:          sc.Engagement.Target,
		RoleID:          sc.Engagement.RoleID,
		Scope:           scopeJSON,
		AuthorizationID: authorizationID,
		Status:          status,
	})
	if err != nil {
		return Result{}, fmt.Errorf("scenario %q: start engagement: %w", sc.Name, err)
	}

	// D1 — an in-memory activity bus the scenario can read back.
	//
	// Nil sink on purpose: no drain goroutine is started, so the harness stays
	// hermetic and the event list is deterministic rather than racing a flush.
	// The ring is sized well above any scenario's event count so nothing is
	// silently evicted — a truncated event list would look exactly like an
	// event that was never published, which is the one confusion this must not
	// create.
	scenarioBus := events.NewMemBusWithDrain(nil, 4096, events.DrainConfig{}, nil)

	// The RoE is signed before any step, as an operator would before testing
	// starts; the sessions bound to the engagement take the signed scope.
	roes := pgdb.NewRoEs(pool)
	boundScope := sc.Engagement.Scope
	var boundRoE sandbox.RoERef
	if spec := sc.Engagement.RoE; spec != nil {
		rebound := &reboundScope{}
		signer := signoff.New(roes, rebound, nil, scenarioBus, signoff.Policy{RequireSignature: spec.Signed}, opts.Logger)
		if err := signScenarioRoE(ctx, pool, roes, signer, eng.ID, *spec); err != nil {
			return Result{}, fmt.Errorf("scenario %q: %w", sc.Name, err)
		}
		if rebound.scope != nil {
			boundScope = *rebound.scope
		}
		boundRoE = rebound.roe
	}

	// C1 — seed the exploit catalogue this scenario declares, so run_exploit can
	// resolve a technique to a real row (and refuse anything else).
	if len(sc.Catalogue) > 0 {
		entries := make([]catalogue.Entry, 0, len(sc.Catalogue))
		for _, c := range sc.Catalogue {
			entries = append(entries, catalogue.Entry{
				Catalogue: catalogue.SourceMetasploit, CatalogueVersion: "scenario@sha256:fixture",
				Module: c.Module, Name: c.Name, Rank: c.Rank, Platform: c.Platform,
				SupportsCheck: c.SupportsCheck, PostAuth: c.PostAuth,
				CVEs: c.CVEs, ATTCKTechniqueIDs: c.ATTCK, Ports: c.Ports,
				SessionTypes: c.SessionTypes,
			})
		}
		if _, err := pgdb.NewExploitCatalogue(pool).Replace(ctx, catalogue.SourceMetasploit, entries); err != nil {
			return Result{}, fmt.Errorf("scenario %q: seed catalogue: %w", sc.Name, err)
		}
	}

	// The binding is the B1 mechanism: scope resolves from context, per caller,
	// never from a process global. Using it here rather than setting some
	// harness-local scope means a regression that reintroduces the global would
	// fail these scenarios.
	binding := sandbox.NewBinding()
	targetUUID := ""
	if eng.TargetID.Valid {
		targetUUID = eng.TargetID.UUID.String()
	}
	sandbox.BindTo(binding, eng.ID, targetUUID, sc.Engagement.Target, sandbox.EngagementState{Scope: boundScope, RoE: boundRoE})
	runCtx := sandbox.WithBinder(ctx, binding)

	// F3 — when the scenario declares a per-sandbox scope, put it on the run
	// context as the sandbox connection's Config.Scope. Enabled stays false so
	// dispatch still degrades to a plain local exec (the single stub); only the
	// scope rides along, so ScopeFromContext returns engagement ∩ sandbox and
	// every gate enforces the intersection, driving an exploit through it exactly
	// as production does.
	if sc.SandboxScope != nil || sc.SandboxZone != "" {
		runCtx = sandbox.WithConfig(runCtx, sandbox.Config{Scope: sc.SandboxScope, Zone: sc.SandboxZone})
	}

	// --- executor + MCP server ------------------------------------------
	srv := mcp.NewServer(opts.Logger)
	// sandbox.Config zero value: Enabled is false, so sandbox.Command degrades
	// to a plain exec.CommandContext and the fixture script runs directly. This
	// is the single stub.
	exec := execgate.NewExecutor(secCfg, sandbox.Config{}, srv, opts.Logger)
	exec.SetRedactor(redactor)
	exec.RegisterTools(srv)

	operator := newScriptedOperator(approvalStore, scriptedAnswers(sc), opts.UnansweredExpiry)
	exec.SetApprovals(execgate.OperatorApproval{Gate: operator, Timeout: opts.ApprovalTimeout, Poll: opts.ApprovalPoll})

	// The production evidence observer: a finished, engagement-bound call stores
	// its output as evidence and is recorded in tool_runs.
	srv.SetExecObserver(w.ToolRunObserver(evStore, runsStore, redactor))

	// D4 — seed the declared coverage denominator before any step runs, so the
	// grid derived at the end is measured against what the scenario said it was
	// testing rather than against whatever it happened to attempt.
	if len(sc.Campaign) > 0 {
		if _, cerr := pgdb.NewCampaignTechniques(pool).Add(ctx, eng.ID, sc.Campaign,
			"declared by scenario "+sc.Name, "scenario"); cerr != nil {
			return Result{}, fmt.Errorf("scenario %q: seed campaign: %w", sc.Name, cerr)
		}
	}

	// A3 — the production built-in handlers, record_vulnerability among them.
	w.RegisterBuiltinTools(srv, pool, engStore, runsStore, redactor, evStore, operator, scenarioBus)

	// --- run the steps ---------------------------------------------------
	res := Result{EngagementID: eng.ID, EvidenceDir: evidenceDir}
	for i, st := range sc.Steps {
		out, _, callErr := srv.CallTool(runCtx, st.Tool, st.Args)
		sr := StepResult{Index: i, Tool: st.Tool, Err: callErr}
		if out != nil {
			sr.IsError = out.IsError
			sr.Text = flatten(out)
		}
		res.Steps = append(res.Steps, sr)
	}

	// --- collect ----------------------------------------------------------
	//
	// Events first, and read straight from the ring rather than through a
	// subscriber: everything was published synchronously on this goroutine
	// during the steps above, so by here the list is complete and stable. Taken
	// before the store reads so that a harness failure listing rows still yields
	// the events that led up to it.
	res.Events = scenarioBus.Recent(events.Filter{})
	if res.Invocations, err = fixtures.invocations(); err != nil {
		return res, err
	}
	if res.ToolRuns, err = runsStore.ListForEngagement(ctx, eng.ID, 200); err != nil {
		return res, fmt.Errorf("scenario %q: list tool runs: %w", sc.Name, err)
	}
	if res.Attempts, err = pgdb.NewExploitAttempts(pool).ListForEngagement(ctx, eng.ID, 200); err != nil {
		return res, fmt.Errorf("scenario %q: list exploit attempts: %w", sc.Name, err)
	}
	if res.AssetGraph, err = engStore.AssetGraph(ctx, eng.ID); err != nil {
		return res, fmt.Errorf("scenario %q: derive the asset graph: %w", sc.Name, err)
	}

	if res.Detections, err = pgdb.NewDetectionResults(pool).ListForEngagement(ctx, eng.ID, 500); err != nil {
		return res, fmt.Errorf("scenario %q: list detection results: %w", sc.Name, err)
	}
	// D4 — derived from what this scenario produced. The campaign set comes
	// from the scenario file, so a scenario declares its own denominator and
	// the grid is reproducible without a database fixture.
	campaign, err := pgdb.NewCampaignTechniques(pool).IDs(ctx, eng.ID)
	if err != nil {
		return res, fmt.Errorf("scenario %q: list campaign techniques: %w", sc.Name, err)
	}
	observations, err := pgdb.NewTechniqueObservations(pool).ListForEngagement(ctx, eng.ID, 500)
	if err != nil {
		return res, fmt.Errorf("scenario %q: list technique observations: %w", sc.Name, err)
	}
	res.Coverage = grid.Derive(grid.Facts{
		EngagementID: eng.ID, Campaign: campaign,
		Observations: observations, Detections: res.Detections,
	})

	if res.Payloads, err = pgdb.NewPayloadArtifacts(pool).ListForEngagement(ctx, eng.ID, 200); err != nil {
		return res, fmt.Errorf("scenario %q: list payload artifacts: %w", sc.Name, err)
	}
	res.Approvals = operator.requests()
	res.UnusedAnswers = operator.unusedAnswers()

	builder := report.NewBuilder(engStore, runsStore, pgdb.NewAuthorizations(pool))
	builder.SetRoEs(roes)
	rep, err := builder.Build(ctx, eng.ID, report.BuildOptions{GeneratedAt: opts.GeneratedAt})
	if err != nil {
		return res, fmt.Errorf("scenario %q: build report: %w", sc.Name, err)
	}
	res.Report = rep

	var sb strings.Builder
	if err := report.NewCoreReporter().Render(ctx, &sb, rep, report.FormatMarkdown, report.ProfileTechnical); err != nil {
		return res, fmt.Errorf("scenario %q: render report: %w", sc.Name, err)
	}
	res.Rendered = sb.String()
	return res, nil
}

// reboundScope records the scope and Rules of Engagement a sign-off rebinds
// the engagement's sessions to.
type reboundScope struct {
	scope *sandbox.Scope
	roe   sandbox.RoERef
}

func (r *reboundScope) RebindEngagement(_ int64, st sandbox.EngagementState) int {
	r.scope, r.roe = &st.Scope, st.RoE
	return 1
}

// scenarioKeySeed derives the signing operator's key, so its key id, and the
// golden report that names it, are stable.
const scenarioKeySeed = 1

// scenarioSignerKey returns the deterministic Ed25519 key and key id for seed.
// It is the same key signofftest.Key gives a test, kept here because the
// harness itself uses it at run time (a signed scenario RoE) and importing test
// support would pull the testing package into the server binary.
func scenarioSignerKey(seed byte) (ed25519.PrivateKey, string) {
	s := make([]byte, ed25519.SeedSize)
	for i := range s {
		s[i] = seed
	}
	priv := ed25519.NewKeyFromSeed(s)
	return priv, attest.KeyID(priv.Public().(ed25519.PublicKey))
}

// signScenarioRoE drafts the declared RoE and signs it: with an enrolled key
// through prepare, sign and verify when spec.Signed, else attested.
func signScenarioRoE(ctx context.Context, pool *pgdb.Pool, roes *pgdb.RoEs, signer *signoff.Signer, engagementID int64, spec RoESpec) error {
	if _, err := roes.SaveDraft(ctx, engagementID, spec.Document, spec.Narrative, "scenario"); err != nil {
		return fmt.Errorf("draft RoE: %w", err)
	}
	const attestation = "reviewed with the client before testing"
	in := signoff.SignInput{SignedBy: spec.Operator, Attestation: attestation}
	if spec.Signed {
		ops := pgdb.NewOperators(pool)
		op, err := ops.Create(ctx, spec.Operator, "")
		if err != nil {
			return fmt.Errorf("create operator: %w", err)
		}
		priv, keyID := scenarioSignerKey(scenarioKeySeed)
		if _, err := ops.EnrolKey(ctx, op.ID, "ed25519", priv.Public().(ed25519.PublicKey), keyID, "scenario", nil); err != nil {
			return fmt.Errorf("enrol key: %w", err)
		}
		p, err := roes.PrepareSignoff(ctx, pgdb.PrepareRoESignoffInput{
			EngagementID: engagementID, Operator: spec.Operator, KeyID: keyID, Attestation: attestation,
		})
		if err != nil {
			return fmt.Errorf("prepare sign-off: %w", err)
		}
		env, err := attest.Sign(priv, p.Statement)
		if err != nil {
			return fmt.Errorf("sign statement: %w", err)
		}
		in = signoff.SignInput{Envelope: &env}
	}
	if _, err := signer.Sign(ctx, engagementID, in); err != nil {
		return fmt.Errorf("sign RoE: %w", err)
	}
	return nil
}

// createScenarioAuthorization inserts the B4 record a scenario declares.
//
// Written directly rather than through an upload handler: the document itself is
// irrelevant to what these scenarios assert, and what matters — the attestation
// and the validity window — is exactly what CoversAt reads.
func createScenarioAuthorization(ctx context.Context, pool *pgdb.Pool, scenarioName string, spec AuthorizationSpec) (*int64, error) {
	from, until, err := spec.Window(time.Now())
	if err != nil {
		return nil, err
	}

	// The digest is a unique key on the table, so it is derived from the
	// scenario name: two scenarios must not collide, and re-running one must
	// not either (each test gets a fresh database).
	sum := sha256.Sum256([]byte("scenario-authorization:" + scenarioName))
	digest := hex.EncodeToString(sum[:])

	var attestedBy *string
	var attestedAt *time.Time
	if spec.Attested {
		who := "scenario-operator"
		now := time.Now()
		attestedBy, attestedAt = &who, &now
	}

	var id int64
	err = pool.QueryRow(ctx, `
		INSERT INTO harness.authorizations
			(title, client_name, document, document_sha256, size_bytes,
			 valid_from, valid_until, attested_by, attested_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
		RETURNING id`,
		orDefault(spec.Title, "Scenario engagement letter"),
		orDefault(spec.ClientName, "Example Corp"),
		[]byte("scenario authorization document"), digest, 31,
		from, until, attestedBy, attestedAt).Scan(&id)
	if err != nil {
		return nil, fmt.Errorf("create authorization: %w", err)
	}
	return &id, nil
}

// scriptedAnswers collects the operator decisions a scenario declares, in step
// order.
func scriptedAnswers(sc Scenario) []ApprovalAnswer {
	var out []ApprovalAnswer
	for _, st := range sc.Steps {
		if st.Expect.Approval != ApprovalNone {
			out = append(out, st.Expect.Approval)
		}
	}
	return out
}

// flatten renders a tool result as the agent would read it.
func flatten(r *toolapi.ToolResult) string {
	if r == nil {
		return ""
	}
	var b strings.Builder
	for _, c := range r.Content {
		b.WriteString(c.Text)
	}
	return b.String()
}

// mkdir creates a directory tree, 0700 because evidence and captured argv can
// both contain target data even after redaction.
func mkdir(path string) error {
	if err := os.MkdirAll(path, 0o700); err != nil {
		return fmt.Errorf("scenario: create %s: %w", path, err)
	}
	return nil
}

func orDefault(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}
