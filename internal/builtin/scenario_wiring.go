package builtin

import (
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/evidence"
	"tester-harness/internal/execgate"
	"tester-harness/internal/mcp"
	"tester-harness/internal/redact"
	"tester-harness/internal/testkit/scenario"
	"tester-harness/internal/toolapi"

	"go.uber.org/zap"
)

// ScenarioWiring forwards this package's production hooks to the golden
// engagement harness (internal/testkit/scenario): the builtin tools exactly as
// the server registers them and the tool-run observer it persists with.
//
// It does nothing else, deliberately. A wiring that adds behaviour of its own
// would make a scenario assert the harness rather than the product.
type ScenarioWiring struct {
	// Logger defaults to a no-op.
	Logger *zap.Logger
}

// The hooks mirror the scenario harness's two links exactly; a drift in either
// signature must be a compile error here, not a scenario that silently stops
// exercising the product's wiring.
var _ scenario.Wiring = ScenarioWiring{}

func (w ScenarioWiring) logger() *zap.Logger {
	if w.Logger == nil {
		return zap.NewNop()
	}
	return w.Logger
}

// RegisterBuiltinTools registers the production handlers a scenario drives:
// record_vulnerability (which owns the evidence linking), coverage, the gated
// exploit tool and payload generation.
func (w ScenarioWiring) RegisterBuiltinTools(srv *mcp.Server, pool *pgdb.Pool, engagements *pgdb.Engagements, runs *pgdb.ToolRuns, redactor *redact.Redactor, store *evidence.Store, approvals execgate.ApprovalGate, bus events.Bus) {
	logger := w.logger()
	findingPriority := pgdb.NewFindingPriority(pool)
	registerVulnerabilityTool(vulnerabilityDeps{server: srv, engagements: engagements, priority: findingPriority, toolRuns: runs, bus: bus, logger: logger})
	registerScopeCoverageTool(srv, engagements, logger)
	registerExploitTools(exploitDeps{
		server:      srv,
		engagements: engagements,
		priority:    findingPriority,
		attempts:    pgdb.NewExploitAttempts(pool),
		cat:         pgdb.NewExploitCatalogue(pool),
		authz:       pgdb.NewAuthorizations(pool),
		approvals:   pgdb.NewApprovals(pool),
		redactor:    redactor,
		evidence:    store,
		bus:         bus,
		logger:      logger,
		recipes:     pgdb.NewRetestRecipes(pool),
	})
	registerPayloadTools(payloadDeps{
		server: srv, engagements: engagements, payloads: pgdb.NewPayloadArtifacts(pool),
		attempts: pgdb.NewExploitAttempts(pool), authz: pgdb.NewAuthorizations(pool),
		approvals: approvals, evidence: store, redactor: redactor, bus: bus,
		approvalTimeout: scenario.DefaultApprovalTimeout, logger: logger,
	})
}

// ToolRunObserver returns the production exec observer that persists a
// finished, engagement-bound execution.
func (w ScenarioWiring) ToolRunObserver(store *evidence.Store, runs *pgdb.ToolRuns, redactor *redact.Redactor) func(toolapi.ExecInfo) {
	return ToolRunObserver(store, runs, nil, redactor, w.logger())
}
