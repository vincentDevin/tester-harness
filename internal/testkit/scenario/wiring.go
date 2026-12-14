package scenario

import (
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/evidence"
	"tester-harness/internal/execgate"
	"tester-harness/internal/mcp"
	"tester-harness/internal/redact"
	"tester-harness/internal/toolapi"
)

// Wiring supplies the two links of the chain that are assembled in
// internal/app, which this package must not import.
//
// # Why inject rather than re-implement
//
// A2's evidence observer and A3's automatic linking are the last steps between
// a tool running and a finding carrying proof. Both live in internal/app: the
// observer is a closure inside app.New, and the linking happens inside the
// production record_vulnerability handler. internal/app imports this package's
// dependencies, so this package cannot import it back.
//
// The tempting shortcut is for the harness to write its own evidence observer
// and call the store directly. That would be a harness asserting a harness: the
// thing under test is precisely whether the PRODUCTION wiring assembles an
// evidence chain, and a test that supplies its own wiring cannot answer that.
// So the caller — a test inside internal/app, where these functions are in
// scope — passes them in.
//
// # What an implementation must do
//
// Nothing but forward. An implementation that adds behaviour of its own
// reintroduces exactly the gap described above.
type Wiring interface {
	// RegisterBuiltinTools registers the production tool handlers on the
	// harness's MCP server — record_vulnerability (which owns A3),
	// record_scope_coverage, and the role-gated server tools such as C2's
	// run_exploit. A scenario's builtin steps go through these handlers rather
	// than writing their rows directly.
	//
	// The pool is passed so the implementation can construct whatever stores a
	// tool needs without this package having to enumerate them; every new
	// Pillar C tool would otherwise widen this signature. The redactor is the
	// harness's own, built from the scenario's tool catalog — a tool handed a
	// nil one would silently persist secrets, which is exactly what the
	// redaction scenario exists to catch. The approval gate is the SCRIPTED
	// operator, which matters for C4: it raises its approval directly rather
	// than through the executor, so without this a payload scenario would wait
	// out the real timeout instead of being answered.
	//
	// The evidence store is the harness's
	// own temp-dir one, so C3's proof records land where a scenario can read
	// them back by digest.
	//
	// The bus is the harness's own in-memory one (D1). It is passed rather than
	// left nil because the technique-level events ARE the product surface Pillar
	// D builds on: a scenario that could not see them would assert the database
	// rows while the thing a SIEM actually consumes went unchecked.
	RegisterBuiltinTools(srv *mcp.Server, pool *pgdb.Pool, engagements *pgdb.Engagements, runs *pgdb.ToolRuns, redactor *redact.Redactor, store *evidence.Store, approvals execgate.ApprovalGate, bus events.Bus)

	// ToolRunObserver returns the production exec observer that persists a
	// finished, engagement-bound execution's output as evidence and records the
	// run in tool_runs.
	ToolRunObserver(store *evidence.Store, runs *pgdb.ToolRuns, redactor *redact.Redactor) func(toolapi.ExecInfo)
}
