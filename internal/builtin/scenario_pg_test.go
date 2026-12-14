package builtin

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"tester-harness/internal/assetgraph"
	"tester-harness/internal/attck"
	"tester-harness/internal/attck/grid"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/proof"
	"tester-harness/internal/redact"
	"tester-harness/internal/testkit/pgtest"
	"tester-harness/internal/testkit/scenario"
	"tester-harness/internal/testkit/signofftest"

	"go.uber.org/zap"
)

// H4 — the golden-engagement harness, driven from the package that owns the
// wiring under test.
//
// These tests live in internal/app rather than in internal/scenario because the
// last two links of the chain — A2's evidence observer and A3's automatic
// linking inside record_vulnerability — are assembled here. A scenario run from
// anywhere else would have to supply its own versions of both, and would then
// be asserting the test's wiring rather than the product's.

var updateScenarioGoldens = flag.Bool("update-scenarios", false,
	"rewrite the scenario golden reports from the current output")

// runScenarioFile loads a scenario from testdata and runs it.
func runScenarioFile(t *testing.T, name string) scenario.Result {
	t.Helper()

	sc, err := scenario.Load(filepath.Join("testdata", "scenarios", name+".json"))
	if err != nil {
		t.Fatalf("load scenario: %v", err)
	}

	dsn := pgtest.Acquire(t)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	pool, err := pgdb.New(ctx, dsn, zap.NewNop())
	if err != nil {
		t.Fatalf("postgres.New: %v", err)
	}
	t.Cleanup(pool.Close)

	res, err := scenario.Run(ctx, sc, pool, ScenarioWiring{Logger: zap.NewNop()}, scenario.Options{
		Dir: t.TempDir(),
	})
	if err != nil {
		t.Fatalf("run scenario %s: %v", name, err)
	}
	assertStepExpectations(t, sc, res)
	return res
}

// assertStepExpectations checks every per-step claim the scenario file makes.
//
// Kept here rather than inside the harness so a scenario's expectations are
// enforced by the test framework (t.Errorf, with all failures reported) rather
// than by returning the first error and hiding the rest.
func assertStepExpectations(t *testing.T, sc scenario.Scenario, res scenario.Result) {
	t.Helper()

	// Invocations only exist for steps that actually reached a tool process, so
	// they are consumed in order rather than indexed by step.
	var nextInvocation int
	for i, st := range sc.Steps {
		if i >= len(res.Steps) {
			t.Fatalf("step %d (%s) did not run", i, st.Tool)
		}
		got := res.Steps[i]
		if got.Err != nil {
			t.Errorf("step %d (%s): transport error: %v", i, st.Tool, got.Err)
			continue
		}

		// One definition of "a tool process was supposed to start", shared with
		// fixture generation so the two cannot disagree.
		ranTool := st.ExpectsDispatch()

		switch {
		case st.Expect.Rejected:
			if !got.IsError {
				t.Errorf("step %d (%s): expected the RoE gate to refuse it, got success:\n%s", i, st.Tool, got.Text)
			}
		case st.Expect.Approval == scenario.ApprovalDeny, st.Expect.Approval == scenario.ApprovalIgnore:
			if !got.IsError {
				t.Errorf("step %d (%s): expected the approval gate to refuse it, got success:\n%s", i, st.Tool, got.Text)
			}
		default:
			if got.IsError {
				t.Errorf("step %d (%s): expected success, got error:\n%s", i, st.Tool, got.Text)
			}
		}

		for _, want := range st.Expect.OutputContains {
			if !strings.Contains(got.Text, want) {
				t.Errorf("step %d (%s): output missing %q:\n%s", i, st.Tool, want, got.Text)
			}
		}

		if ranTool {
			if nextInvocation >= len(res.Invocations) {
				t.Errorf("step %d (%s): expected %s to run, but no invocation was recorded", i, st.Tool, st.DispatchTarget())
				continue
			}
			argv := res.Invocations[nextInvocation]
			nextInvocation++
			if len(st.Expect.Argv) > 0 && !slices.Equal(argv, st.Expect.Argv) {
				t.Errorf("step %d (%s): argv mismatch\n got: %q\nwant: %q", i, st.Tool, argv, st.Expect.Argv)
			}
		}
	}

	if nextInvocation != len(res.Invocations) {
		t.Errorf("%d tool invocations were recorded but only %d steps expected to run — "+
			"something executed that the scenario did not sanction:\n%q",
			len(res.Invocations), nextInvocation, res.Invocations[nextInvocation:])
	}

	// A scripted answer that was never consumed means an action the scenario
	// expected to be gated silently stopped being gated. Output assertions would
	// not catch that on their own.
	if len(res.UnusedAnswers) > 0 {
		t.Errorf("%d scripted operator decisions were never used — expected approval prompts that never appeared: %v",
			len(res.UnusedAnswers), res.UnusedAnswers)
	}
}

// TestScenarioWebEngagement is the harness's central claim: a scripted
// engagement produces a report whose evidence chain assembled itself.
func TestScenarioWebEngagement(t *testing.T) {
	res := runScenarioFile(t, "web-engagement")

	if len(res.Report.Findings) != 1 {
		t.Fatalf("report has %d findings, want 1", len(res.Report.Findings))
	}
	f := res.Report.Findings[0]

	// The assertion this whole harness exists for. Nothing in the scenario
	// called LinkFindingToRuns: the chain is a property of the system.
	if len(f.Evidence) == 0 {
		t.Fatal("the finding carries no evidence — A3 did not link the tool run that produced it")
	}
	if f.Evidence[0].Tool != "nuclei" {
		t.Errorf("evidence tool = %q, want the scanner that ran", f.Evidence[0].Tool)
	}
	if f.Evidence[0].SHA256 == "" {
		t.Error("evidence carries no content address — the output never reached the blob store")
	}

	// The blob is real and holds what the fixture printed, which is what makes
	// the report's proof section a fact rather than a claim.
	blob := filepath.Join(res.EvidenceDir,
		f.Evidence[0].SHA256[0:2], f.Evidence[0].SHA256[2:4], f.Evidence[0].SHA256)
	body, err := os.ReadFile(blob)
	if err != nil {
		t.Fatalf("read evidence blob: %v", err)
	}
	if !strings.Contains(string(body), "unauth-rce") {
		t.Errorf("evidence blob does not contain the tool's output:\n%s", body)
	}

	if f.ATTCKTechniqueID != "T1190" {
		t.Errorf("ATT&CK technique = %q, want T1190", f.ATTCKTechniqueID)
	}

	// Negative space: an excluded test must read as deliberate.
	if len(res.Report.Scope.OutOfScope) == 0 {
		t.Error("the report does not record the out-of-scope test")
	}

	if len(res.Approvals) != 0 {
		t.Errorf("nothing in this scenario is high risk, but %d approvals were raised", len(res.Approvals))
	}

	assertGolden(t, "web-engagement", res.Rendered)
}

// TestScenarioGatedAndDenied covers the refusal paths: an out-of-scope target,
// an approval the operator denies, and an approval nobody answers.
func TestScenarioGatedAndDenied(t *testing.T) {
	res := runScenarioFile(t, "gated-and-denied")

	// Two high-risk actions were held; neither ran.
	if len(res.Approvals) != 2 {
		t.Fatalf("approvals raised = %d, want 2 (one denied, one left to expire)", len(res.Approvals))
	}
	for _, a := range res.Approvals {
		if a.ToolName != "metasploit" {
			t.Errorf("approval raised for %q, want metasploit", a.ToolName)
		}
	}

	// Exactly one tool process ran: the in-scope scan. Everything else was
	// refused before reaching a process, which is the only assertion that
	// distinguishes "blocked" from "ran and we ignored the result".
	if len(res.Invocations) != 1 {
		t.Fatalf("tool processes that ran = %d, want 1:\n%q", len(res.Invocations), res.Invocations)
	}

	// The out-of-scope denial must name the rule, not just fail.
	denied := res.Steps[1]
	if !strings.Contains(strings.ToLower(denied.Text), "scope") {
		t.Errorf("the out-of-scope refusal does not explain itself:\n%s", denied.Text)
	}

	// A denial and an expiry are both refusals, and both must say so.
	for _, i := range []int{2, 3} {
		if !res.Steps[i].IsError {
			t.Errorf("step %d ran despite the approval gate", i)
		}
	}

	if len(res.Report.Findings) != 0 {
		t.Errorf("report has findings, but nothing was confirmed in this scenario: %+v", res.Report.Findings)
	}
	if len(res.Report.Scope.OutOfScope) == 0 {
		t.Error("the report does not record the excluded host")
	}
	if len(res.Report.Scope.NotRun) == 0 {
		t.Error("the report does not record the test that was held and denied")
	}

	assertGolden(t, "gated-and-denied", res.Rendered)
}

// TestScenarioRedaction asserts the claim that a secret reaches the tool and
// nothing else.
//
// Worth stating why this needs an end-to-end scenario rather than a unit test
// of internal/redact: that package is well covered on its own, but the property
// that matters is a WIRING property — the executor must pass the real value and
// persist the masked one, through two different policies (marker-based for
// args, pattern-based for free text) applied at two different layers. A unit
// test cannot notice that one of those calls was dropped.
func TestScenarioRedaction(t *testing.T) {
	const (
		argSecret    = "hunter2-correct-horse"
		outputSecret = "tok-9f3c-super-secret"
	)
	res := runScenarioFile(t, "redaction")

	// The tool ran with the real credential. If this ever fails, redaction has
	// started breaking the product: a masked password authenticates against
	// nothing.
	if len(res.Invocations) != 1 {
		t.Fatalf("tool invocations = %d, want 1", len(res.Invocations))
	}
	if !slices.Contains(res.Invocations[0], argSecret) {
		t.Errorf("the tool did not receive the real credential; redaction altered execution: %q", res.Invocations[0])
	}

	// The durable copy carries the mask, not the secret.
	if len(res.ToolRuns) != 1 {
		t.Fatalf("persisted tool runs = %d, want 1", len(res.ToolRuns))
	}
	run := res.ToolRuns[0]
	if got, _ := run.Args["password"].(string); got != redact.Mask {
		t.Errorf("tool_runs.args password = %q, want %q", got, redact.Mask)
	}
	for k, v := range run.Args {
		if s, ok := v.(string); ok && strings.Contains(s, argSecret) {
			t.Errorf("tool_runs.args[%s] leaks the credential: %q", k, s)
		}
	}

	// The evidence blob is redacted BEFORE hashing, so the secret must not be on
	// disk under any address.
	if run.StdoutAddress == "" {
		t.Fatal("the run stored no evidence address")
	}
	sha := strings.TrimPrefix(run.StdoutAddress, "sha256:")
	body, err := os.ReadFile(filepath.Join(res.EvidenceDir, sha[0:2], sha[2:4], sha))
	if err != nil {
		t.Fatalf("read evidence blob: %v", err)
	}
	if strings.Contains(string(body), outputSecret) {
		t.Errorf("the evidence blob on disk contains the credential the tool printed:\n%s", body)
	}
	if !strings.Contains(string(body), "svc-backup") {
		t.Errorf("redaction gutted the audit record — the non-secret output is gone:\n%s", body)
	}

	// And nothing leaked into the operator-facing report.
	if strings.Contains(res.Rendered, argSecret) || strings.Contains(res.Rendered, outputSecret) {
		t.Error("the rendered report contains a credential")
	}
}

// TestScenarioRendersIdentically is the reproducibility claim, made against a
// produced engagement rather than a hand-seeded one.
//
// A4 already asserts that the builder is deterministic over stored rows. This
// asserts the stronger and more useful thing: running the same scripted
// engagement twice, through the real executor and the real gates, produces
// byte-identical reports.
func TestScenarioRendersIdentically(t *testing.T) {
	first := runScenarioFile(t, "web-engagement")
	second := runScenarioFile(t, "web-engagement")

	if normalizeReport(first.Rendered) != normalizeReport(second.Rendered) {
		t.Errorf("two runs of the same scenario rendered differently\n--- first ---\n%s\n--- second ---\n%s",
			first.Rendered, second.Rendered)
	}
	if first.Rendered == "" {
		t.Fatal("the scenario rendered an empty report")
	}
	// The injected report timestamp is NOT normalized away by accident: it is
	// the one time value the caller controls, and honouring it is what makes a
	// report reproducible on demand.
	if !strings.Contains(first.Rendered, "2026-03-15T12:00:00Z") {
		t.Error("the report did not honour the injected GeneratedAt")
	}
	if !strings.Contains(first.Rendered, "No language model produced") {
		t.Error("the rendered report omits the determinism notice")
	}
}

// volatileTime matches an RFC3339 timestamp in a rendered report.
//
// Two timestamps in the output come from the database clock — when the
// engagement started, and when each tool run was captured — and neither is
// injectable through the store API the way report.BuildOptions.GeneratedAt is.
// They are normalized before the golden comparison.
//
// This does NOT weaken the determinism claim, and it is worth being precise
// about why. The claim is that the same engagement renders the same CONTENT
// every time, not that time stands still: severities, CVSS, ATT&CK mappings,
// assets, ordering, scope, the evidence chain and — most tellingly — the
// content-addressed sha256 of every blob are all compared byte for byte. A
// digest is reproducible only if the bytes that produced it were, so the
// evidence addresses in the golden are the sharpest assertion in the file.
//
// Row IDs are deliberately NOT normalized: pgtest.Acquire hands each test a
// freshly created database, so serials are deterministic, and normalizing them
// would mask evidence linked to the wrong finding.
var volatileTime = regexp.MustCompile(`\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z`)

// normalizeReport replaces database-clock timestamps with a placeholder.
func normalizeReport(s string) string {
	return volatileTime.ReplaceAllString(s, "<TIME>")
}

// assertGolden compares a rendered report against its committed golden.
//
// The golden files fail loudly on purpose, exactly like the report package's
// and the route table's: a diff here means the operator-facing output of an
// engagement changed, which is a thing to look at rather than to regenerate
// reflexively. Update with:
//
//	go test ./internal/app -run TestScenario -update-scenarios
func assertGolden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", "scenarios", name+".golden.md")

	got = normalizeReport(got)

	if *updateScenarioGoldens {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatalf("update golden: %v", err)
		}
		t.Logf("updated %s", path)
		return
	}

	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden (run with -update-scenarios to create it): %v", err)
	}
	if string(want) != got {
		t.Errorf("rendered report differs from %s\n--- want ---\n%s\n--- got ---\n%s", path, want, got)
	}
}

// TestScenarioGatedExploit is C2's acceptance: every gate in the chain, with
// the negative cases carrying the weight.
//
// The single most important assertion is the invocation count. Five exploit
// attempts are made and exactly ONE tool process starts — an invented module
// path, a dry run, an out-of-scope target and a denied approval all stop before
// anything touches a host.
func TestScenarioGatedExploit(t *testing.T) {
	res := runScenarioFile(t, "gated-exploit")

	if len(res.Attempts) != 5 {
		t.Fatalf("recorded %d exploit attempts, want 5 — every call must leave a row, refusals included",
			len(res.Attempts))
	}

	// ListForEngagement is newest-first; index by what happened instead.
	byOutcome := map[string]int{}
	for _, a := range res.Attempts {
		byOutcome[a.Outcome]++
	}
	if byOutcome[pgdb.OutcomeRefused] != 3 {
		t.Errorf("refused attempts = %d, want 3 (invented module, out of scope, approval denied): %v",
			byOutcome[pgdb.OutcomeRefused], byOutcome)
	}
	if byOutcome[pgdb.OutcomePlanned] != 1 {
		t.Errorf("planned attempts = %d, want 1 (the dry run): %v", byOutcome[pgdb.OutcomePlanned], byOutcome)
	}
	if byOutcome[pgdb.OutcomeInconclusive] != 1 {
		t.Errorf("inconclusive attempts = %d, want 1: %v", byOutcome[pgdb.OutcomeInconclusive], byOutcome)
	}

	// C2 never claims success. Deciding an exploit PROVED something needs a
	// declared predicate, which is C3; reporting it here on the strength of a
	// clean exit is the overclaiming this check exists to prevent.
	for _, a := range res.Attempts {
		if a.Proven() {
			t.Errorf("attempt #%d claims proof, but C2 has no success predicate: %+v", a.ID, a)
		}
	}

	// Approval was FORCED: this engagement's scope carries no require_approval
	// clause at all, and an approval was still raised for each execution that
	// got that far.
	if len(res.Approvals) != 2 {
		t.Errorf("approval requests raised = %d, want 2 — approval must be forced for execution even when "+
			"the engagement's rules of engagement never asked for it", len(res.Approvals))
	}

	// The dry-run row is a plan and nothing more.
	var plan pgdb.ExploitAttempt
	for _, a := range res.Attempts {
		if a.Outcome == pgdb.OutcomePlanned {
			plan = a
		}
	}
	if plan.Mode != pgdb.AttemptModeDryRun {
		t.Errorf("the planned attempt has mode %q, want %q", plan.Mode, pgdb.AttemptModeDryRun)
	}
	if plan.FinishedAt != nil {
		t.Error("a plan claims to have finished")
	}

	// Every executed attempt names the authorization that covered it.
	for _, a := range res.Attempts {
		if a.Mode != pgdb.AttemptModeExecuted || a.Outcome == pgdb.OutcomeRefused {
			continue
		}
		if a.AuthorizationID == nil {
			t.Errorf("attempt #%d ran without naming an authorization", a.ID)
		}
	}

	// Every attempt that did not succeed says why, and how that is known:
	// each refusal by the rule that made it, the run by what its output shows.
	refusals := map[string]string{}
	for _, a := range res.Attempts {
		switch a.Outcome {
		case pgdb.OutcomeRefused:
			refusals[a.FailureBasis] = a.FailureCause
		case pgdb.OutcomePlanned:
			if a.FailureCause != "" {
				t.Errorf("a plan carries a failure cause: %+v", a)
			}
		case pgdb.OutcomeInconclusive:
			if a.FailureCause == "" || a.SignatureSet == "" {
				t.Errorf("an inconclusive run is unattributed: %q %q %q", a.FailureCause, a.FailureBasis, a.SignatureSet)
			}
		}
	}
	if want := map[string]string{"input:catalogue_miss": "agent_input", "gate:out_of_scope": "policy", "gate:approval_denied": "approval"}; !maps.Equal(refusals, want) {
		t.Errorf("refusal causes = %v, want %v", refusals, want)
	}

	// Module options are redacted in the durable copy. The denied attempt
	// carried a password; it must not have reached the database.
	for _, a := range res.Attempts {
		for k, v := range a.Params {
			if s, ok := v.(string); ok && strings.Contains(s, "hunter2-should-not-persist") {
				t.Errorf("attempt #%d persisted a credential in params[%s]", a.ID, k)
			}
		}
	}
}

// TestScenarioSandboxScopeIntersects is F3's H4 acceptance: an exploit is driven
// through the INTERSECTED scope (engagement ∩ sandbox) end to end, through the
// real gate chain. A host the engagement covers but the sandbox does not is
// refused by the intersection before any human is asked; the in-both host runs
// (through forced approval) and records inconclusive; and the one sanctioned
// bounded hop is permitted only because it is explicitly declared AND still
// inside the engagement.
func TestScenarioSandboxScopeIntersects(t *testing.T) {
	res := runScenarioFile(t, "sandbox-scope-intersection")

	attempts := append([]pgdb.ExploitAttempt(nil), res.Attempts...)
	slices.SortFunc(attempts, func(a, b pgdb.ExploitAttempt) int { return int(a.ID - b.ID) })
	if len(attempts) != 3 {
		t.Fatalf("recorded %d attempts, want 3 — every call leaves a row", len(attempts))
	}

	byOutcome := map[string]int{}
	for _, a := range attempts {
		byOutcome[a.Outcome]++
	}
	// One refusal (out of the SANDBOX scope though inside the engagement), and
	// two inconclusive executions (the in-both host and the sanctioned hop).
	if byOutcome[pgdb.OutcomeRefused] != 1 {
		t.Errorf("refused = %d, want 1 (the host outside the sandbox's vantage): %v", byOutcome[pgdb.OutcomeRefused], byOutcome)
	}
	if byOutcome[pgdb.OutcomeInconclusive] != 2 {
		t.Errorf("inconclusive = %d, want 2 (in-both host + bounded hop): %v", byOutcome[pgdb.OutcomeInconclusive], byOutcome)
	}

	// The refusal is a scope refusal, and it names the intersection rather than
	// the engagement alone — the target IS inside the engagement's 10.0.0.0/8.
	refused := attempts[0]
	if refused.Outcome != pgdb.OutcomeRefused {
		t.Fatalf("first attempt outcome = %q, want refused", refused.Outcome)
	}
	if !strings.Contains(refused.PolicyDecision, "scope") {
		t.Errorf("refusal decision = %q, want a scope reason", refused.PolicyDecision)
	}

	// Forced approval was raised for the two executions that passed the
	// intersected scope; the refused one never reached a human.
	if len(res.Approvals) != 2 {
		t.Errorf("approvals raised = %d, want 2 (a denied scope refusal is not put to an operator)", len(res.Approvals))
	}

	// F3 secondary — the sandbox's declared vantage is denormalized onto every
	// attempt this run wrote (refusals included), threaded from Config.Zone.
	for _, a := range attempts {
		if a.Vantage != "vlan-40" {
			t.Errorf("attempt #%d vantage = %q, want %q (threaded from the sandbox's zone)", a.ID, a.Vantage, "vlan-40")
		}
	}
}

// TestScenarioProofOfExploit is C3's acceptance, and the design it asserts is
// worth stating plainly: the SAME module runs twice against the same host,
// through the same gates, with the same approval. The only difference is
// whether the declared predicate held.
//
// That is what makes "proven" mean something. If a clean exit could promote a
// finding, the two runs would be indistinguishable.
func TestScenarioProofOfExploit(t *testing.T) {
	res := runScenarioFile(t, "proof-of-exploit")

	// Oldest first, so the narrative reads in the order it happened.
	attempts := append([]pgdb.ExploitAttempt(nil), res.Attempts...)
	slices.SortFunc(attempts, func(a, b pgdb.ExploitAttempt) int { return int(a.ID - b.ID) })
	if len(attempts) != 3 {
		t.Fatalf("recorded %d attempts, want 3", len(attempts))
	}

	failed, proven, undeclared := attempts[0], attempts[1], attempts[2]

	if failed.Outcome != pgdb.OutcomeInconclusive {
		t.Errorf("the run whose predicate did not hold is %q, want inconclusive", failed.Outcome)
	}
	if proven.Outcome != pgdb.OutcomeSucceeded || !proven.Proven() {
		t.Errorf("the run that opened a session is %q, want succeeded", proven.Outcome)
	}
	// A module with no session types and no declared predicate cannot be
	// promoted however cheerful its output is — this stub prints "Success!".
	if undeclared.Outcome != pgdb.OutcomeInconclusive {
		t.Errorf("an attempt with no declared predicate is %q, want inconclusive — "+
			"nobody said in advance how they would know it worked", undeclared.Outcome)
	}

	// The proof is an artifact, not an assertion: the successful attempt cites a
	// content-addressed evidence blob, and that blob holds the evaluation.
	if len(proven.EvidenceAddresses) == 0 {
		t.Fatal("the proven attempt cites no evidence — 'proven' would be a claim rather than a fact")
	}
	sha := strings.TrimPrefix(proven.EvidenceAddresses[0], "sha256:")
	body, err := os.ReadFile(filepath.Join(res.EvidenceDir, sha[0:2], sha[2:4], sha))
	if err != nil {
		t.Fatalf("read proof evidence: %v", err)
	}
	var stored proof.Result
	if err := json.Unmarshal(body, &stored); err != nil {
		t.Fatalf("proof evidence is not readable: %v\n%s", err, body)
	}
	if !stored.Held || stored.Predicate.Kind != proof.KindSessionOpened {
		t.Errorf("stored proof does not describe what was checked: %+v", stored)
	}
	if !strings.Contains(stored.Excerpt, "session 1 opened") {
		t.Errorf("the stored excerpt does not contain the span it rests on: %q", stored.Excerpt)
	}

	// The failed run also files its evaluation. A negative result is evidence —
	// "this exploit did not work here" is a finding-shaped fact, and discarding
	// it would leave a report unable to say what was tried.
	if len(failed.EvidenceAddresses) == 0 {
		t.Error("the inconclusive attempt filed no evaluation; a negative result is still evidence")
	}

	// Promotion: exactly one finding, and it is confirmed BECAUSE the exploit
	// proved it — not because the agent said so.
	if len(res.Report.Findings) != 1 {
		t.Fatalf("report has %d findings, want 1", len(res.Report.Findings))
	}
	if got := res.Report.Findings[0].Status; got != "confirmed" {
		t.Errorf("finding status = %q, want confirmed — a held predicate must promote it", got)
	}
}

// TestProofPromotionHasNoModelInTheLoop pins the boundary A4 drew for reports
// and C3 inherits: the model may narrate, it may not decide what is true.
//
// A grep-style assertion rather than a behavioural one, because the failure it
// guards against is somebody later "improving" the verdict by asking an LLM
// whether the exploit looked successful — which reads as a reasonable change
// and quietly destroys the product's central claim.
func TestProofPromotionHasNoModelInTheLoop(t *testing.T) {
	src, err := os.ReadFile("exploit_tools.go")
	if err != nil {
		t.Fatalf("read exploit_tools.go: %v", err)
	}
	for _, banned := range []string{"openai", "llm", "Completion", "agentLoop"} {
		if strings.Contains(strings.ToLower(string(src)), strings.ToLower(banned)) {
			t.Errorf("exploit_tools.go references %q — deciding whether an exploit succeeded must not "+
				"involve a language model", banned)
		}
	}
}

// TestScenarioAssetGraphIsDerived is the asset graph's acceptance through the
// harness: the graph a real scripted engagement produces is derived from its
// recorded findings and exploit attempts, through the loader the API serves,
// with no model involved.
//
// It reuses proof-of-exploit because that scenario already produces the shape
// worth graphing: one finding, three attempts, exactly one of which is proof.
func TestScenarioAssetGraphIsDerived(t *testing.T) {
	res := runScenarioFile(t, "proof-of-exploit")
	g := res.AssetGraph

	if g.EngagementID != res.EngagementID {
		t.Errorf("graph is for engagement %d, want %d", g.EngagementID, res.EngagementID)
	}
	if !strings.Contains(g.Notice, "No language model") {
		t.Errorf("the derived graph carries no determinism notice: %q", g.Notice)
	}

	kinds := map[assetgraph.Kind]int{}
	var proven int
	for _, n := range g.Nodes {
		kinds[n.Kind]++
		if n.Proven {
			proven++
		}
	}
	if kinds[assetgraph.KindFinding] != 1 {
		t.Errorf("finding nodes = %d, want 1: a finding is kept whether or not a host accounts for it", kinds[assetgraph.KindFinding])
	}
	if kinds[assetgraph.KindAttempt] != 3 {
		t.Errorf("attempt nodes = %d, want 3: a failed attempt belongs on the graph too", kinds[assetgraph.KindAttempt])
	}
	// Exactly one attempt is proof, and it is the one whose predicate held.
	// The graph must not launder the other two into looking equivalent.
	if proven != 1 {
		t.Errorf("nodes claiming proof = %d, want 1", proven)
	}

	// An attempt made against the finding follows from it, by its recorded
	// finding id. One made against no finding is kept too: this scenario
	// discovers no hosts, so it is marked unattached. No links were declared.
	followed := map[string]bool{}
	for _, e := range g.Edges {
		if e.Confidence != assetgraph.Exact {
			t.Errorf("unexpected %s edge in a scenario that declared none: %+v", e.Confidence, e)
		}
		if e.Rule == assetgraph.RuleFindingID {
			followed[e.From] = true
		}
	}
	for _, a := range res.Attempts {
		id := fmt.Sprintf("attempt:%d", a.ID)
		i := slices.IndexFunc(g.Nodes, func(n assetgraph.Node) bool { return n.ID == id })
		switch {
		case i < 0:
			t.Errorf("attempt %d is not on the graph", a.ID)
		case a.FindingID != nil && !followed[id]:
			t.Errorf("attempt %d was made against finding %d, but no edge says so", a.ID, *a.FindingID)
		case a.FindingID == nil && !g.Nodes[i].Unattached:
			t.Errorf("attempt %d against no finding or host is not marked unattached: %+v", a.ID, g.Nodes[i])
		}
	}

	// Every edge lands on a node that exists, or a renderer either crashes or
	// invents the missing vertex.
	ids := map[string]bool{}
	for _, n := range g.Nodes {
		ids[n.ID] = true
	}
	for _, e := range g.Edges {
		if !ids[e.From] || !ids[e.To] {
			t.Errorf("dangling edge: %+v", e)
		}
	}
}

// TestScenarioPayloadArtifact is C4's acceptance. The gates here are the
// strictest in the product, and every one of them is asserted by a refusal
// rather than by the one success.
func TestScenarioPayloadArtifact(t *testing.T) {
	res := runScenarioFile(t, "payload-artifact")

	// Five calls, five rows. A refusal that leaves no record is a refusal
	// nobody can audit.
	if len(res.Payloads) != 5 {
		t.Fatalf("payload rows = %d, want 5 — every call leaves one, refusals included: %+v",
			len(res.Payloads), res.Payloads)
	}

	byStatus := map[string]int{}
	for _, p := range res.Payloads {
		byStatus[p.Status]++
	}
	if byStatus[pgdb.PayloadGenerated] != 1 {
		t.Errorf("generated = %d, want exactly 1: %v", byStatus[pgdb.PayloadGenerated], byStatus)
	}
	if byStatus[pgdb.PayloadRefused] != 3 {
		t.Errorf("refused = %d, want 3 (no plan, out of scope, approval denied): %v",
			byStatus[pgdb.PayloadRefused], byStatus)
	}
	if byStatus[pgdb.PayloadPlanned] != 1 {
		t.Errorf("planned = %d, want 1: %v", byStatus[pgdb.PayloadPlanned], byStatus)
	}

	// Exactly one msfvenom process ran. Four calls were refused before the
	// generator was reached — including the one whose approval was denied.
	if len(res.Invocations) != 1 {
		t.Fatalf("generator ran %d times, want 1: %q", len(res.Invocations), res.Invocations)
	}

	var built pgdb.PayloadArtifact
	for _, p := range res.Payloads {
		if p.Built() {
			built = p
		}
	}

	// The built artifact names every gate it passed. These are foreign keys, so
	// "who authorized this and who approved it" resolves to a person and a
	// moment rather than to a flag somebody set.
	if built.AuthorizationID == nil {
		t.Error("the generated payload names no authorization")
	}
	if built.ApprovalRequestID == nil {
		t.Error("the generated payload names no approval — approval is per artifact, not per engagement")
	}
	if built.PlanAttemptID == nil {
		t.Error("the generated payload names no plan; nothing is built that was not planned")
	}

	// The artifact is addressed by the digest of its exact bytes, and those
	// bytes are really in the evidence store — which is what makes the
	// deconfliction record answerable rather than a description.
	if !hexOK(built.ArtifactSHA256) {
		t.Fatalf("artifact digest is not a sha256: %q", built.ArtifactSHA256)
	}
	sha := built.ArtifactSHA256
	body, err := os.ReadFile(filepath.Join(res.EvidenceDir, sha[0:2], sha[2:4], sha))
	if err != nil {
		t.Fatalf("the artifact is not in the evidence store: %v", err)
	}
	if !strings.Contains(string(body), "PAYLOAD-BYTES-PLACEHOLDER") {
		t.Errorf("stored artifact does not match what the generator produced:\n%s", body)
	}

	// Deconfliction: enough for a client's blue team to recognise this in their
	// own telemetry, including the listener they would see in a firewall log.
	for _, k := range []string{"sha256", "payload", "format", "built_for", "lhost", "lport"} {
		if _, ok := built.Deconfliction[k]; !ok {
			t.Errorf("deconfliction record is missing %q: %+v", k, built.Deconfliction)
		}
	}
	if built.Deconfliction["sha256"] != built.ArtifactSHA256 {
		t.Error("the deconfliction record cites a different digest than the row")
	}

	// Refusals carry no artifact. A row claiming bytes it does not have would
	// be worse than one admitting it produced nothing.
	for _, p := range res.Payloads {
		if p.Built() {
			continue
		}
		if p.ArtifactSHA256 != "" || p.ArtifactBytes != nil {
			t.Errorf("a %s row claims an artifact: %+v", p.Status, p)
		}
	}
}

// The plan is permission to build ONE specific thing. Accepting any plan id
// would make the requirement a formality a caller satisfies with whatever id it
// has lying around.
func TestPayloadPlanMustMatchTheBuild(t *testing.T) {
	res := runScenarioFile(t, "payload-artifact")

	var plan pgdb.PayloadArtifact
	for _, p := range res.Payloads {
		if p.Status == pgdb.PayloadPlanned {
			plan = p
		}
	}
	if plan.PlanAttemptID == nil {
		t.Fatal("the plan row does not reference its own attempt")
	}

	// The plan and the build agree on payload and asset — that is what
	// verifyPlan checks, and what makes the plan meaningful.
	for _, p := range res.Payloads {
		if !p.Built() {
			continue
		}
		if p.Payload != plan.Payload || !strings.EqualFold(p.TargetAsset, plan.TargetAsset) {
			t.Errorf("the build does not match its plan: built %s for %s, planned %s for %s",
				p.Payload, p.TargetAsset, plan.Payload, plan.TargetAsset)
		}
	}
}

// --- D1: technique-level activity events ---------------------------------

// eventsOfType returns the scenario's published events of one type, in order.
func eventsOfType(res scenario.Result, typ string) []events.ActivityEvent {
	var out []events.ActivityEvent
	for _, ev := range res.Events {
		if ev.Type == typ {
			out = append(out, ev)
		}
	}
	return out
}

// TestScenarioPublishesTechniqueLevelEvents is D1's acceptance criterion.
//
// The generic tool_call the exec observer already publishes says "run_exploit
// ran". Detection correlation needs which technique, against which asset, with
// what outcome, and over what window — none of which tool_call carries. This
// asserts the three new events carry them, through the same scenario that
// exercises C3's proof path end to end.
func TestScenarioPublishesTechniqueLevelEvents(t *testing.T) {
	res := runScenarioFile(t, "proof-of-exploit")

	attempted := eventsOfType(res, events.TypeExploitAttempted)
	if len(attempted) != len(res.Attempts) {
		t.Fatalf("published %d exploit_attempted events for %d attempt rows — the event stream and "+
			"the audit trail must not disagree about what was tried", len(attempted), len(res.Attempts))
	}

	for _, ev := range attempted {
		if ev.EngagementID != res.EngagementID {
			t.Errorf("event is not scoped to the engagement: %+v", ev)
		}
		if ev.Payload[events.PayloadAttemptID] == nil {
			t.Errorf("exploit_attempted cites no attempt id: %+v", ev.Payload)
		}
		if s, _ := ev.Payload[events.PayloadTechnique].(string); s == "" {
			t.Errorf("exploit_attempted carries no technique: %+v", ev.Payload)
		}
		if s, _ := ev.Payload[events.PayloadTargetAsset].(string); s == "" {
			t.Errorf("exploit_attempted carries no target asset — nothing to correlate against: %+v", ev.Payload)
		}
		// dry_run must be distinguishable in the stream: streaming a dry run to
		// a customer SOC as a real execution poisons their detection metrics.
		mode, _ := ev.Payload[events.PayloadMode].(string)
		if mode != pgdb.AttemptModeDryRun && mode != pgdb.AttemptModeExecuted {
			t.Errorf("exploit_attempted mode = %q, want dry_run or executed", mode)
		}
		if s, _ := ev.Payload[events.PayloadOutcome].(string); s == "" {
			t.Errorf("exploit_attempted carries no outcome: %+v", ev.Payload)
		}
	}

	// The verdict rides its own event, and only for attempts a predicate was
	// actually evaluated for.
	validated := eventsOfType(res, events.TypeProofValidated)
	if len(validated) == 0 {
		t.Fatal("no proof_validated events — C3's verdict is invisible to a SIEM")
	}
	sawHeld := false
	for _, ev := range validated {
		if ev.Payload[events.PayloadAttemptID] == nil {
			t.Errorf("proof_validated cites no attempt id: %+v", ev.Payload)
		}
		held, ok := ev.Payload[events.PayloadVerdict].(bool)
		if !ok {
			t.Errorf("proof_validated verdict is not a bool: %+v", ev.Payload)
		}
		if held {
			sawHeld = true
			if kind, _ := ev.Payload[events.PayloadPredicate].(string); kind == "" {
				t.Error("a held verdict names no predicate — the claim would rest on nothing")
			}
		}
	}
	if !sawHeld {
		t.Error("no held verdict published, but the scenario proves one attempt")
	}

	// Not asserted here: that the generic tool_call still fires. The harness's
	// exec observer (scenario/run.go) forwards only A2's evidence hook and has
	// never published tool_call — that happens in app.New's observer, which is
	// outside what a scenario drives. Adding a second copy of it to the harness
	// would mean the harness testing its own reimplementation rather than the
	// product, which scenario.Wiring's doc comment explicitly warns against.
	//
	// The "rides alongside, not instead of" property is instead structural: D1
	// touches no part of the exec observer, and publishes from the attempt
	// recorder and the payload path only.
}

// TestTechniqueEventsCarryNoSecrets is the redaction half of D1.
//
// exploit_attempts.params is redacted before insert (C0). An event that
// re-published the live values would undo that and route them straight to any
// subscribed outbound webhook, which is a worse leak than the table ever was
// because it leaves the machine.
//
// Asserted as a strict key ALLOWLIST rather than by hunting for known secret
// strings. A substring search only catches the secrets a test author thought
// of; an allowlist fails the moment anyone widens the payload at all, which is
// the actual risk here — someone adding "params" for debugging convenience.
func TestTechniqueEventsCarryNoSecrets(t *testing.T) {
	allowed := map[string]map[string]bool{
		events.TypeExploitAttempted: {
			events.PayloadAttemptID: true, events.PayloadTechnique: true,
			events.PayloadATTCKID: true, events.PayloadTargetAsset: true,
			events.PayloadMode: true, events.PayloadOutcome: true,
			events.PayloadCatalogue: true,
			// Why an attempt that did not succeed failed (#67): a cause from a
			// fixed set and how it is known, never the tool's output.
			events.PayloadFailureCause: true, events.PayloadFailureBasis: true,
		},
		events.TypeProofValidated: {
			events.PayloadAttemptID: true, events.PayloadTechnique: true,
			events.PayloadATTCKID: true, events.PayloadPredicate: true,
			events.PayloadVerdict: true, events.PayloadReason: true,
			events.PayloadOutcome: true,
			// proof_strength is a non-secret tier derived from predicate_kind
			// (strong/moderate/none) — reviewed and added to the wire contract.
			events.PayloadProofStrength: true,
		},
		events.TypePayloadGenerated: {
			events.PayloadArtifactID: true, events.PayloadTechnique: true,
			events.PayloadATTCKID: true, events.PayloadFormat: true,
		},
	}

	checked := 0
	for _, name := range []string{"proof-of-exploit", "gated-exploit", "payload-artifact"} {
		res := runScenarioFile(t, name)
		for _, ev := range res.Events {
			keys, ok := allowed[ev.Type]
			if !ok {
				continue
			}
			checked++
			for k := range ev.Payload {
				if !keys[k] {
					t.Errorf("%s (scenario %s) carries unexpected payload key %q — D1 events are a "+
						"wire contract and must not grow silently: %+v", ev.Type, name, k, ev.Payload)
				}
			}
		}
	}
	if checked == 0 {
		t.Fatal("no technique-level events were checked — the assertion is vacuous")
	}
}

// --- D4: the coverage heatmap --------------------------------------------

// TestScenarioCoverageGrid is D4's acceptance criterion, asserted through the
// same harness every other pillar item uses.
//
// The scenario declares a campaign of three techniques and runs two of them.
// Nothing adjudicates the results, because adjudication is deliberately not
// agent-reachable — which makes this precisely the zero-detection case the grid
// has to render honestly, and the one where a careless implementation would
// print "your SOC missed everything".
func TestScenarioCoverageGrid(t *testing.T) {
	res := runScenarioFile(t, "coverage-heatmap")
	g := res.Coverage

	if g.Summary.CampaignSize != 3 {
		t.Fatalf("campaign_size = %d, want 3 — the denominator is what the scenario declared, "+
			"not what it happened to attempt", g.Summary.CampaignSize)
	}

	// THE assertion. Two techniques ran and nobody said whether they were seen.
	// Not one of them may be reported as a detection gap.
	if g.Summary.Missed != 0 {
		t.Fatalf("grid reports %d MISSED techniques with zero detection rows in existence — "+
			"this is a fabricated coverage gap, the exact failure the detection layer exists to prevent",
			g.Summary.Missed)
	}
	if g.Summary.Unknown != 2 {
		t.Errorf("unknown = %d, want 2 (the two attempted techniques)", g.Summary.Unknown)
	}
	// And the technique nobody ran is OUR gap, not the customer's.
	if g.Summary.NotAttempted != 1 {
		t.Errorf("not_attempted = %d, want 1 — a technique we never ran cannot have been missed",
			g.Summary.NotAttempted)
	}

	// The grid renders at all with zero detection rows: columns exist, cells
	// exist, nothing panicked. H6 exists because of exactly this bug class.
	if len(g.Tactics) != 15 {
		t.Errorf("grid has %d tactic columns, want 15", len(g.Tactics))
	}
	if len(g.Cells) == 0 {
		t.Error("grid has no cells — the page would render blank")
	}

	// Every cell is drillable back to the evidence.
	for _, c := range g.Cells {
		switch c.State {
		case grid.StateNotAttempted:
			if len(c.ObservationIDs) != 0 {
				t.Errorf("%s/%s is not_attempted but cites observations %v", c.Tactic, c.ATTCKTechniqueID, c.ObservationIDs)
			}
		default:
			if len(c.ObservationIDs) == 0 {
				t.Errorf("%s/%s is %q but cites no observation, so nothing is drillable",
					c.Tactic, c.ATTCKTechniqueID, c.State)
			}
		}
	}

	// Provenance travels with the grid.
	if g.DatasetVersion != attck.DatasetVersion {
		t.Errorf("dataset_version = %q, want %q", g.DatasetVersion, attck.DatasetVersion)
	}
	if g.Notice == "" {
		t.Error("the grid states no determinism notice")
	}
}

// TestScenarioCoverageIsDeterministic pins the acceptance criterion that the
// same engagement data yields a byte-identical grid — the same claim C1's
// ranking makes, and the reason the grid can be shown to a client at all.
func TestScenarioCoverageIsDeterministic(t *testing.T) {
	first := runScenarioFile(t, "coverage-heatmap").Coverage
	second := runScenarioFile(t, "coverage-heatmap").Coverage

	// Observation ids differ between runs (each test gets its own database), so
	// compare everything else.
	normalize := func(g grid.Grid) grid.Grid {
		out := g
		out.Cells = append([]grid.Cell(nil), g.Cells...)
		for i := range out.Cells {
			out.Cells[i].ObservationIDs = nil
		}
		out.EngagementID = 0
		return out
	}
	a, err := json.Marshal(normalize(first))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	b, err := json.Marshal(normalize(second))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if string(a) != string(b) {
		t.Errorf("two runs of the same scenario produced different grids:\n%s\n\n%s", a, b)
	}
}

// TestScenarioSignedRoE is the signed sign-off end to end: the engagement is
// planned until an enrolled key signs its RoE, the signed (narrower) scope is
// what the gate enforces, the audited roe_signed event carries the sign-off
// reference, and the report states a verified signature, never a typed name.
func TestScenarioSignedRoE(t *testing.T) {
	res := runScenarioFile(t, "signed-roe")
	_, keyID := signofftest.Key(1)

	signed := eventsOfType(res, events.TypeRoESigned)
	if len(signed) != 1 {
		t.Fatalf("roe_signed events = %d, want 1", len(signed))
	}
	pl := signed[0].Payload
	if pl["assurance"] != pgdb.AssuranceSigned || pl["key_id"] != keyID || pl["signed_by"] != "alice" ||
		pl["signoff_id"] == nil || pl["statement_sha256"] == "" || pl["activated"] != true {
		t.Errorf("roe_signed payload = %v", pl)
	}

	r := res.Report.RoE
	if r == nil || r.Current == nil || r.Current.Assurance != pgdb.AssuranceSigned || r.Current.KeyID != keyID || r.Current.SignedBy != "alice" {
		t.Fatalf("report RoE = %+v", r)
	}
	for _, want := range []string{"signed by **alice**", "| Assurance | signed: operator signature verified at sign-off |", keyID} {
		if !strings.Contains(res.Rendered, want) {
			t.Errorf("report lacks %q", want)
		}
	}
	assertGolden(t, "signed-roe", res.Rendered)
}
