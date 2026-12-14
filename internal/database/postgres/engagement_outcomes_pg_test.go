package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"tester-harness/internal/events"
	"tester-harness/internal/outcome"

	"github.com/jackc/pgx/v5"
)

// TestEngagementOutcomeLedger pins the ledger's aggregation over the facts a
// closed engagement leaves: findings by triage status and severity, retest
// results, attempts by outcome and failure cause, scope coverage, tool-run
// cost, priority decisions, campaign techniques and the RoE in force, and
// that finish and its record commit together.
func TestEngagementOutcomeLedger(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	ctx := context.Background()
	engagements := NewEngagements(pool)
	engagements.SetTargets(NewTargets(pool))

	eng, err := engagements.Start(ctx, Engagement{
		Name: "ledger", Target: "app.example.com", TargetVersion: "1.4.2",
		RoleID: "web-pentest", Opsec: "balanced",
	})
	if err != nil {
		t.Fatalf("Start = %v", err)
	}

	finding := func(title, severity, fingerprint, status string) int64 {
		t.Helper()
		id, _, err := engagements.RecordFinding(ctx, RecordFindingInput{
			EngagementID: eng.ID, TargetID: eng.TargetID, Title: title, Severity: severity, Fingerprint: fingerprint,
		})
		if err != nil {
			t.Fatalf("RecordFinding(%s) = %v", title, err)
		}
		if status != "open" {
			if _, err := pool.Exec(ctx, `UPDATE harness.vulnerabilities SET status = $2 WHERE id = $1`, id, status); err != nil {
				t.Fatalf("set finding status: %v", err)
			}
		}
		return id
	}
	confirmed := finding("RCE", "critical", "fp-rce", "confirmed")
	open := finding("Missing header", "low", "fp-header", "open")
	finding("Banner", "info", "fp-banner", "false_positive")

	// A retest of the baseline that fixed one finding and left one vulnerable.
	retestEng, err := engagements.Start(ctx, Engagement{Name: "ledger-retest", Target: "app.example.com"})
	if err != nil {
		t.Fatalf("Start retest = %v", err)
	}
	var runID int64
	if err := pool.QueryRow(ctx, `INSERT INTO harness.retest_runs
		(baseline_engagement_id, retest_engagement_id, status, finished_at)
		VALUES ($1, $2, 'finished', now()) RETURNING id`, eng.ID, retestEng.ID).Scan(&runID); err != nil {
		t.Fatalf("insert retest run: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO harness.retest_results
		(retest_run_id, finding_id, outcome, answered)
		VALUES ($1, $2, 'fixed', true), ($1, $3, 'still_vulnerable', false)`, runID, confirmed, open); err != nil {
		t.Fatalf("insert retest results: %v", err)
	}

	// One attempt planned and one refused by policy: by outcome and by cause.
	if _, err := pool.Exec(ctx, `INSERT INTO harness.exploit_attempts
		(engagement_id, target_asset, technique, mode, outcome, failure_cause, finished_at)
		VALUES ($1, 'app.example.com', 'sqli', 'dry_run', 'planned', '', NULL),
		       ($1, 'app.example.com', 'xss', 'dry_run', 'refused', 'policy', now())`, eng.ID); err != nil {
		t.Fatalf("insert attempts: %v", err)
	}

	runs := NewToolRuns(pool)
	for _, in := range []RecordToolRunInput{
		{EngagementID: eng.ID, ToolName: "nmap", DurationMS: 120},
		{EngagementID: eng.ID, ToolName: "nuclei", DurationMS: 80},
	} {
		if _, err := runs.Record(ctx, in); err != nil {
			t.Fatalf("record tool run %s: %v", in.ToolName, err)
		}
	}

	if _, err := NewCampaignTechniques(pool).Add(ctx, eng.ID, []string{"T1595", "T1046"}, "recon", "test"); err != nil {
		t.Fatalf("add campaign: %v", err)
	}

	// Two decisions for one finding: only the latest counts.
	if _, err := pool.Exec(ctx, `INSERT INTO harness.finding_priority
		(finding_id, outcome, input_tuple, matched_rule, policy_version, computed_at)
		VALUES ($1, 'track', '{}'::jsonb, '', 'test', now() - interval '1 hour'),
		       ($1, 'act', '{}'::jsonb, '', 'test', now())`, confirmed); err != nil {
		t.Fatalf("insert priority: %v", err)
	}

	if _, err := pool.Exec(ctx, `INSERT INTO harness.engagement_scope_coverage
		(engagement_id, test_id, state, reason)
		VALUES ($1, 'test-run', 'run', NULL),
		       ($1, 'test-skipped', 'not_run', 'no credentials'),
		       ($1, 'test-denied', 'out_of_scope', 'client excluded it')`, eng.ID); err != nil {
		t.Fatalf("insert scope coverage: %v", err)
	}

	var roeID int64
	const roeHash = "sha256:0123456789abcdef"
	if err := pool.QueryRow(ctx, `INSERT INTO harness.roe_documents
		(engagement_id, version, status, document, content_hash, signed_by, signed_at)
		VALUES ($1, 1, 'signed', '{}'::jsonb, $2, 'operator:test', now()) RETURNING id`, eng.ID, roeHash).Scan(&roeID); err != nil {
		t.Fatalf("insert RoE: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE harness.engagements SET current_roe_id = $2 WHERE id = $1`, eng.ID, roeID); err != nil {
		t.Fatalf("attach RoE: %v", err)
	}

	outcomes := NewEngagementOutcomes(pool)
	outcomes.SetCoverage(func(context.Context, int64) *outcome.Coverage {
		return &outcome.Coverage{Techniques: 4, Planned: 3, NotAttempted: 1, Detected: 2}
	})

	finished, ledger, err := engagements.FinishWithOutcome(ctx, eng.ID, "complete", nil, outcomes)
	if err != nil {
		t.Fatalf("FinishWithOutcome = %v", err)
	}
	if finished.Status != "complete" || finished.FinishedAt == nil {
		t.Errorf("finished = %+v, want complete with a timestamp", finished)
	}
	if ledger.EngagementID != eng.ID || ledger.Target != "app.example.com" || ledger.TargetVersion != "1.4.2" ||
		ledger.RoleID != "web-pentest" || ledger.Opsec != "balanced" {
		t.Errorf("ledger subject = %+v", ledger)
	}
	if ledger.RoEID == nil || *ledger.RoEID != roeID || ledger.RoEContentHash != roeHash {
		t.Errorf("ledger RoE = (%v, %q), want (%d, %q)", ledger.RoEID, ledger.RoEContentHash, roeID, roeHash)
	}
	if want := []string{"T1046", "T1595"}; !reflect.DeepEqual(ledger.CampaignTechniques, want) {
		t.Errorf("campaign = %v, want %v", ledger.CampaignTechniques, want)
	}
	wantDispositions := map[string]int{"open": 1, "confirmed": 1, "remediated": 0, "accepted_risk": 0, "false_positive": 1}
	if !reflect.DeepEqual(ledger.FindingsByDisposition, wantDispositions) {
		t.Errorf("dispositions = %v, want %v", ledger.FindingsByDisposition, wantDispositions)
	}
	wantSeverities := map[string]int{"critical": 1, "high": 0, "medium": 0, "low": 1, "info": 1, "unknown": 0}
	if !reflect.DeepEqual(ledger.FindingsBySeverity, wantSeverities) {
		t.Errorf("severities = %v, want %v", ledger.FindingsBySeverity, wantSeverities)
	}
	if ledger.Retest == nil || ledger.Retest.Runs != 1 || ledger.Retest.Fixed != 1 || ledger.Retest.StillVulnerable != 1 {
		t.Errorf("retest = %+v, want one run with one fixed and one still vulnerable", ledger.Retest)
	}
	if ledger.Attempts.ByOutcome["planned"] != 1 || ledger.Attempts.ByOutcome["refused"] != 1 ||
		ledger.Attempts.ByOutcome["failed"] != 0 {
		t.Errorf("attempt outcomes = %v", ledger.Attempts.ByOutcome)
	}
	if ledger.Attempts.ByFailureCause["policy"] != 1 || ledger.Attempts.ByFailureCause["defended"] != 0 {
		t.Errorf("failure causes = %v", ledger.Attempts.ByFailureCause)
	}
	if ledger.Cost.ToolCalls != 2 || ledger.Cost.ToolDurationMS != 200 {
		t.Errorf("cost = %+v, want 2 calls / 200 ms", ledger.Cost)
	}
	if ledger.PriorityMix["act"] != 1 || ledger.PriorityMix["track"] != 0 || ledger.PriorityMix["attend"] != 0 {
		t.Errorf("priority mix = %v, want the latest decision only", ledger.PriorityMix)
	}
	wantScope := map[string]int{"run": 1, "not_run": 1, "out_of_scope": 1}
	if !reflect.DeepEqual(ledger.ScopeCoverage, wantScope) {
		t.Errorf("scope coverage = %v, want %v", ledger.ScopeCoverage, wantScope)
	}
	if ledger.Coverage == nil || ledger.Coverage.Detected != 2 || ledger.Coverage.Techniques != 4 {
		t.Errorf("coverage = %+v, want the injected roll-up", ledger.Coverage)
	}
	if ledger.ComputedAt.IsZero() {
		t.Error("computed_at is zero")
	}

	// The stored row carries exactly what the finish returned.
	var (
		storedTechniques                                                                             []string
		dispJSON, sevJSON, retestJSON, attemptsJSON, coverageJSON, scopeJSON, costJSON, priorityJSON []byte
		computedAt                                                                                   time.Time
	)
	if err := pool.QueryRow(ctx, `SELECT campaign_techniques, findings_by_disposition, findings_by_severity,
			retest, attempts, coverage, scope_coverage, cost, priority_mix, computed_at
		FROM harness.engagement_outcomes WHERE engagement_id = $1`, eng.ID).Scan(
		&storedTechniques, &dispJSON, &sevJSON, &retestJSON, &attemptsJSON, &coverageJSON,
		&scopeJSON, &costJSON, &priorityJSON, &computedAt); err != nil {
		t.Fatalf("read stored ledger: %v", err)
	}
	if !reflect.DeepEqual(storedTechniques, ledger.CampaignTechniques) {
		t.Errorf("stored campaign = %v, want %v", storedTechniques, ledger.CampaignTechniques)
	}
	if !computedAt.Equal(ledger.ComputedAt) {
		t.Errorf("stored computed_at = %v, want %v", computedAt, ledger.ComputedAt)
	}
	var (
		storedDispositions map[string]int
		storedSeverities   map[string]int
		storedRetest       outcome.Retest
		storedAttempts     outcome.Attempts
		storedCoverage     outcome.Coverage
		storedScope        map[string]int
		storedCost         outcome.Cost
		storedPriorities   map[string]int
	)
	for name, decode := range map[string]error{
		"dispositions": json.Unmarshal(dispJSON, &storedDispositions),
		"severities":   json.Unmarshal(sevJSON, &storedSeverities),
		"retest":       json.Unmarshal(retestJSON, &storedRetest),
		"attempts":     json.Unmarshal(attemptsJSON, &storedAttempts),
		"coverage":     json.Unmarshal(coverageJSON, &storedCoverage),
		"scope":        json.Unmarshal(scopeJSON, &storedScope),
		"cost":         json.Unmarshal(costJSON, &storedCost),
		"priorities":   json.Unmarshal(priorityJSON, &storedPriorities),
	} {
		if decode != nil {
			t.Errorf("decode stored %s: %v", name, decode)
		}
	}
	if !reflect.DeepEqual(storedDispositions, ledger.FindingsByDisposition) {
		t.Errorf("stored dispositions = %v, want %v", storedDispositions, ledger.FindingsByDisposition)
	}
	if !reflect.DeepEqual(storedSeverities, ledger.FindingsBySeverity) {
		t.Errorf("stored severities = %v, want %v", storedSeverities, ledger.FindingsBySeverity)
	}
	if ledger.Retest == nil || !reflect.DeepEqual(storedRetest, *ledger.Retest) {
		t.Errorf("stored retest = %+v, want %+v", storedRetest, ledger.Retest)
	}
	if !reflect.DeepEqual(storedAttempts, ledger.Attempts) {
		t.Errorf("stored attempts = %+v, want %+v", storedAttempts, ledger.Attempts)
	}
	if ledger.Coverage == nil || !reflect.DeepEqual(storedCoverage, *ledger.Coverage) {
		t.Errorf("stored coverage = %+v, want %+v", storedCoverage, ledger.Coverage)
	}
	if !reflect.DeepEqual(storedScope, ledger.ScopeCoverage) {
		t.Errorf("stored scope = %v, want %v", storedScope, ledger.ScopeCoverage)
	}
	if storedCost != ledger.Cost {
		t.Errorf("stored cost = %+v, want %+v", storedCost, ledger.Cost)
	}
	if !reflect.DeepEqual(storedPriorities, ledger.PriorityMix) {
		t.Errorf("stored priorities = %v, want %v", storedPriorities, ledger.PriorityMix)
	}
}

// TestEngagementOutcomeOptionalFactsStayNull pins the degrade rule: without a
// retest, a priority decision or a coverage source the columns stay NULL.
func TestEngagementOutcomeOptionalFactsStayNull(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	ctx := context.Background()
	engagements := NewEngagements(pool)
	engagements.SetTargets(NewTargets(pool))

	eng, err := engagements.Start(ctx, Engagement{Name: "bare", Target: "bare.example.com"})
	if err != nil {
		t.Fatalf("Start = %v", err)
	}
	if _, _, err := engagements.FinishWithOutcome(ctx, eng.ID, "aborted", nil, NewEngagementOutcomes(pool)); err != nil {
		t.Fatalf("FinishWithOutcome = %v", err)
	}

	var retest, coverage, priority *string
	if err := pool.QueryRow(ctx, `SELECT retest::text, coverage::text, priority_mix::text
		FROM harness.engagement_outcomes WHERE engagement_id = $1`, eng.ID).
		Scan(&retest, &coverage, &priority); err != nil {
		t.Fatalf("read ledger: %v", err)
	}
	if retest != nil || coverage != nil || priority != nil {
		t.Errorf("optional columns = (%v, %v, %v), want all NULL", retest, coverage, priority)
	}
}

// TestEngagementOutcomeFinishAtomicity fails every statement of the finish and
// its ledger, and requires the close and the record to roll back together.
func TestEngagementOutcomeFinishAtomicity(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	ctx := context.Background()
	engagements := NewEngagements(pool)
	engagements.SetTargets(NewTargets(pool))
	eng, err := engagements.Start(ctx, Engagement{Name: "atomic", Target: "atomic.example.com"})
	if err != nil {
		t.Fatalf("Start = %v", err)
	}
	outcomes := NewEngagementOutcomes(pool)
	outcomes.SetCoverage(func(context.Context, int64) *outcome.Coverage { return nil })

	faults := withFaults(pool)
	failed := failEachStatement(t, pool, faults, true, func(int) error {
		_, _, err := engagements.FinishWithOutcome(ctx, eng.ID, "complete", nil, outcomes)
		return err
	})
	// BEGIN, the update, eight fact reads and the ledger insert are all pinned.
	if failed[stmtBegin] != 1 || failed[stmtRow] < 4 || failed[stmtQuery] < 5 {
		t.Errorf("failed statements = %v, want begin and every finish and fact statement", failed)
	}

	got, err := engagements.Get(ctx, eng.ID)
	if err != nil || got.Status != "complete" {
		t.Fatalf("after the fault sweep engagement = %+v (%v), want the successful run's complete", got, err)
	}
	var rows int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM harness.engagement_outcomes WHERE engagement_id = $1`, eng.ID).Scan(&rows); err != nil {
		t.Fatalf("count ledger: %v", err)
	}
	if rows != 1 {
		t.Errorf("ledger rows = %d, want exactly the successful run's row", rows)
	}
}

// TestFinishHookFailureRollsBack pins that a failing hook leaves the
// engagement open and no ledger row behind.
func TestFinishHookFailureRollsBack(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	ctx := context.Background()
	engagements := NewEngagements(pool)
	engagements.SetTargets(NewTargets(pool))
	eng, err := engagements.Start(ctx, Engagement{Name: "rollback", Target: "rollback.example.com"})
	if err != nil {
		t.Fatalf("Start = %v", err)
	}
	_, err = engagements.finishWith(ctx, eng.ID, "complete", nil,
		func(context.Context, pgx.Tx, Engagement) error { return errors.New("ledger broke") })
	if err == nil || !strings.Contains(err.Error(), "ledger broke") {
		t.Fatalf("finishWith = %v, want the hook's error", err)
	}
	got, err := engagements.Get(ctx, eng.ID)
	if err != nil || got.Status != EngagementInProgress || got.FinishedAt != nil {
		t.Errorf("after a failed hook engagement = %+v (%v), want still in progress", got, err)
	}
	if _, err := pool.Exec(ctx, `SELECT 1`); err != nil {
		t.Fatalf("pool unusable after rollback: %v", err)
	}
}

// TestEngagementOutcomeWriteRefusals pins the store's guards and the subject
// read for an engagement that does not exist.
func TestEngagementOutcomeWriteRefusals(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	ctx := context.Background()

	var unconfigured *EngagementOutcomes
	if _, err := unconfigured.WriteTx(ctx, nil, Engagement{}, nil); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Errorf("nil store = %v, want not configured", err)
	}
	if _, err := unconfigured.Get(ctx, 1); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Errorf("nil store Get = %v, want not configured", err)
	}
	if _, err := unconfigured.Recompute(ctx, 1); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Errorf("nil store Recompute = %v, want not configured", err)
	}
	if NewEngagementOutcomes(nil) != nil {
		t.Error("NewEngagementOutcomes(nil) must be nil")
	}
	if _, err := NewEngagementOutcomes(pool).WriteTx(ctx, nil, Engagement{ID: 1}, nil); err == nil || !strings.Contains(err.Error(), "no transaction") {
		t.Errorf("nil tx = %v, want no transaction", err)
	}
	if _, err := (&engagementFacts{db: pool, id: 987654}).Subject(ctx); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing engagement subject = %v, want ErrNotFound", err)
	}
}

// TestEngagementOutcomeInsertFailureBlocksFinish pins that a ledger write
// that cannot be stored refuses the close rather than closing without one.
func TestEngagementOutcomeInsertFailureBlocksFinish(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	ctx := context.Background()
	engagements := NewEngagements(pool)
	engagements.SetTargets(NewTargets(pool))
	eng, err := engagements.Start(ctx, Engagement{Name: "no-ledger", Target: "no-ledger.example.com"})
	if err != nil {
		t.Fatalf("Start = %v", err)
	}
	if _, err := pool.Exec(ctx, `DROP TABLE harness.engagement_outcomes`); err != nil {
		t.Fatalf("drop ledger table: %v", err)
	}
	if _, _, err := engagements.FinishWithOutcome(ctx, eng.ID, "complete", nil, NewEngagementOutcomes(pool)); err == nil {
		t.Fatal("FinishWithOutcome = nil, want the ledger write's failure")
	}
	got, err := engagements.Get(ctx, eng.ID)
	if err != nil || got.Status != EngagementInProgress || got.FinishedAt != nil {
		t.Errorf("engagement = %+v (%v), want still in progress", got, err)
	}
}

// TestEngagementOutcomeRewritesItsOneRow pins the one-row-per-engagement rule:
// closing again replaces the record rather than appending a second.
func TestEngagementOutcomeRewritesItsOneRow(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	ctx := context.Background()
	engagements := NewEngagements(pool)
	engagements.SetTargets(NewTargets(pool))
	eng, err := engagements.Start(ctx, Engagement{Name: "rewrite", Target: "rewrite.example.com"})
	if err != nil {
		t.Fatalf("Start = %v", err)
	}
	outcomes := NewEngagementOutcomes(pool)
	read := func() (string, time.Time) {
		t.Helper()
		var body []byte
		var at time.Time
		if err := pool.QueryRow(ctx, `SELECT to_jsonb(o) - 'computed_at', computed_at
			FROM harness.engagement_outcomes o WHERE engagement_id = $1`, eng.ID).Scan(&body, &at); err != nil {
			t.Fatalf("read ledger: %v", err)
		}
		return string(body), at
	}

	if _, _, err := engagements.FinishWithOutcome(ctx, eng.ID, "complete", nil, outcomes); err != nil {
		t.Fatalf("first finish = %v", err)
	}
	firstBody, firstAt := read()
	if _, _, err := engagements.FinishWithOutcome(ctx, eng.ID, "complete", nil, outcomes); err != nil {
		t.Fatalf("second finish = %v", err)
	}
	secondBody, secondAt := read()
	if firstBody != secondBody {
		t.Errorf("ledger body changed across finishes:\n%s\n%s", firstBody, secondBody)
	}
	if secondAt.Before(firstAt) {
		t.Errorf("computed_at went backwards: %v then %v", firstAt, secondAt)
	}
	var rows int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM harness.engagement_outcomes WHERE engagement_id = $1`, eng.ID).Scan(&rows); err != nil {
		t.Fatalf("count: %v", err)
	}
	if rows != 1 {
		t.Errorf("rows = %d, want one", rows)
	}
}

// TestEngagementAbortWritesOutcomeLedger pins the operator abort path: an
// aborted engagement gets its ledger row in the abort transaction.
func TestEngagementAbortWritesOutcomeLedger(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	ctx := context.Background()
	engagements := NewEngagements(pool)
	engagements.SetTargets(NewTargets(pool))
	engagements.SetOutcomes(NewEngagementOutcomes(pool))

	eng, err := engagements.Start(ctx, Engagement{Name: "abort-ledger", Target: "abort.example.com"})
	if err != nil {
		t.Fatalf("Start = %v", err)
	}
	aborted, ledger, err := engagements.Abort(ctx, eng.ID, "out of scope traffic", "alice", nil)
	if err != nil {
		t.Fatalf("Abort = %v", err)
	}
	if aborted.Status != EngagementAborted {
		t.Errorf("aborted status = %q, want aborted", aborted.Status)
	}
	if ledger.EngagementID != eng.ID {
		t.Errorf("aborted ledger = %+v, want the written ledger", ledger)
	}
	var target string
	if err := pool.QueryRow(ctx, `SELECT target FROM harness.engagement_outcomes WHERE engagement_id = $1`, eng.ID).Scan(&target); err != nil {
		t.Fatalf("aborted engagement has no ledger: %v", err)
	}
	if target != "abort.example.com" {
		t.Errorf("ledger target = %q, want abort.example.com", target)
	}
}

// TestEngagementAbortLedgerFailureStillStops pins the stop guarantee: a ledger
// write that fails (here, the table is gone) does not roll the abort back. The
// engagement is aborted, and the failure is recorded on its notes and as a
// failed outcome event — never silently.
func TestEngagementAbortLedgerFailureStillStops(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	ctx := context.Background()
	engagements := NewEngagements(pool)
	engagements.SetTargets(NewTargets(pool))
	engagements.SetOutcomes(NewEngagementOutcomes(pool))

	eng, err := engagements.Start(ctx, Engagement{Name: "abort-no-ledger", Target: "abort-fail.example.com"})
	if err != nil {
		t.Fatalf("Start = %v", err)
	}
	if _, err := pool.Exec(ctx, `DROP TABLE harness.engagement_outcomes`); err != nil {
		t.Fatalf("drop ledger table: %v", err)
	}
	aborted, ledger, err := engagements.Abort(ctx, eng.ID, "", "alice", nil)
	if err != nil {
		t.Fatalf("Abort = %v, want the stop to survive a ledger fault", err)
	}
	if aborted.Status != EngagementAborted || aborted.FinishedAt == nil {
		t.Errorf("aborted = %+v, want aborted with a timestamp", aborted)
	}
	if ledger.EngagementID != 0 {
		t.Errorf("ledger = %+v, want none written when the write failed", ledger)
	}
	// The failure is recorded on the committed row and on the returned struct
	// (they carry the same note), and as a failed outcome event — never silent.
	if !strings.Contains(aborted.Notes, "Outcome ledger could not be written at abort") {
		t.Errorf("returned abort notes = %q, want the ledger failure recorded", aborted.Notes)
	}
	got, err := engagements.Get(ctx, eng.ID)
	if err != nil || got.Status != EngagementAborted {
		t.Fatalf("after abort = %+v (%v), want aborted", got, err)
	}
	if got.Notes != aborted.Notes {
		t.Errorf("committed notes = %q, returned notes = %q, want them to match", got.Notes, aborted.Notes)
	}
	if !strings.Contains(got.Notes, "Outcome ledger could not be written at abort") {
		t.Errorf("abort notes = %q, want the ledger failure recorded", got.Notes)
	}
	if len(aborted.Audited) != 1 || aborted.Audited[0].Type != events.TypeEngagementOutcome ||
		aborted.Audited[0].Status != events.StatusFailed {
		t.Fatalf("abort audited = %+v, want the failed outcome event", aborted.Audited)
	}
}

// TestEngagementOutcomeGet pins the read path: the stored ledger is returned
// verbatim, and an engagement without one (still open, or closed before the
// ledger landed) is a typed ErrNotFound.
func TestEngagementOutcomeGet(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	ctx := context.Background()
	engagements := NewEngagements(pool)
	engagements.SetTargets(NewTargets(pool))
	outcomes := NewEngagementOutcomes(pool)

	eng, err := engagements.Start(ctx, Engagement{Name: "get", Target: "get.example.com", RoleID: "web-pentest"})
	if err != nil {
		t.Fatalf("Start = %v", err)
	}
	if _, err := outcomes.Get(ctx, eng.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get before close = %v, want ErrNotFound", err)
	}

	finished, written, err := engagements.FinishWithOutcome(ctx, eng.ID, "complete", nil, outcomes)
	if err != nil {
		t.Fatalf("FinishWithOutcome = %v", err)
	}
	if finished.Status != "complete" {
		t.Fatalf("finished = %+v", finished)
	}
	got, err := outcomes.Get(ctx, eng.ID)
	if err != nil {
		t.Fatalf("Get = %v", err)
	}
	if got.EngagementID != eng.ID || got.Target != "get.example.com" || got.RoleID != "web-pentest" {
		t.Errorf("got subject = %+v", got)
	}
	if !reflect.DeepEqual(got.FindingsByDisposition, written.FindingsByDisposition) ||
		!reflect.DeepEqual(got.FindingsBySeverity, written.FindingsBySeverity) {
		t.Errorf("read-back disagrees with the written ledger:\n%+v\n%+v", got, written)
	}
	if got.ComputedAt.IsZero() {
		t.Error("read-back computed_at is zero")
	}
	if got.RecomputeCount != 0 || got.RecomputedAt != nil {
		t.Errorf("read-back recompute = (%d, %v), want (0, nil)", got.RecomputeCount, got.RecomputedAt)
	}
}

// TestEngagementOutcomeRecompute pins the recompute path: recomputing an
// unchanged engagement yields identical facts, advances the counter and sets
// recomputed_at, and reflects a late change only once recomputed.
func TestEngagementOutcomeRecompute(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	ctx := context.Background()
	engagements := NewEngagements(pool)
	engagements.SetTargets(NewTargets(pool))
	outcomes := NewEngagementOutcomes(pool)

	eng, err := engagements.Start(ctx, Engagement{Name: "recompute", Target: "recompute.example.com"})
	if err != nil {
		t.Fatalf("Start = %v", err)
	}
	fid, _, err := engagements.RecordFinding(ctx, RecordFindingInput{
		EngagementID: eng.ID, TargetID: eng.TargetID, Title: "x", Severity: "high", Fingerprint: "fp-rc",
	})
	if err != nil {
		t.Fatalf("RecordFinding = %v", err)
	}
	if _, _, err := engagements.FinishWithOutcome(ctx, eng.ID, "complete", nil, outcomes); err != nil {
		t.Fatalf("FinishWithOutcome = %v", err)
	}

	first, err := outcomes.Recompute(ctx, eng.ID)
	if err != nil {
		t.Fatalf("Recompute = %v", err)
	}
	if first.RecomputeCount != 1 || first.RecomputedAt == nil {
		t.Errorf("first recompute = (%d, %v), want count 1 with a timestamp", first.RecomputeCount, first.RecomputedAt)
	}

	// A late retest result lands after close; the ledger does not silently
	// change until it is recomputed.
	retestEng, err := engagements.Start(ctx, Engagement{Name: "recompute-r", Target: "recompute.example.com"})
	if err != nil {
		t.Fatalf("Start retest = %v", err)
	}
	var runID int64
	if err := pool.QueryRow(ctx, `INSERT INTO harness.retest_runs
		(baseline_engagement_id, retest_engagement_id, status, finished_at)
		VALUES ($1, $2, 'finished', now()) RETURNING id`, eng.ID, retestEng.ID).Scan(&runID); err != nil {
		t.Fatalf("insert retest run: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO harness.retest_results
		(retest_run_id, finding_id, outcome, answered)
		VALUES ($1, $2, 'fixed', true)`, runID, fid); err != nil {
		t.Fatalf("insert retest result: %v", err)
	}

	before, err := outcomes.Get(ctx, eng.ID)
	if err != nil {
		t.Fatalf("Get = %v", err)
	}
	if before.Retest != nil {
		t.Errorf("ledger retest before recompute = %+v, want nil (a late retest is not silently reflected)", before.Retest)
	}

	second, err := outcomes.Recompute(ctx, eng.ID)
	if err != nil {
		t.Fatalf("second Recompute = %v", err)
	}
	if second.RecomputeCount != 2 {
		t.Errorf("second recompute count = %d, want 2", second.RecomputeCount)
	}
	if second.Retest == nil || second.Retest.Fixed != 1 || second.Retest.Runs != 1 {
		t.Errorf("second recompute retest = %+v, want one finished run with one fixed", second.Retest)
	}
}

// TestEngagementOutcomeRecomputeRequiresClosed pins the recompute gate: an
// open engagement is refused with ErrEngagementNotClosed and gains no row,
// while an aborted one recomputes.
func TestEngagementOutcomeRecomputeRequiresClosed(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	ctx := context.Background()
	engagements := NewEngagements(pool)
	engagements.SetTargets(NewTargets(pool))
	outcomes := NewEngagementOutcomes(pool)

	eng, err := engagements.Start(ctx, Engagement{Name: "recompute-open", Target: "ro.example.com"})
	if err != nil {
		t.Fatalf("Start = %v", err)
	}
	if _, err := outcomes.Recompute(ctx, eng.ID); !errors.Is(err, ErrEngagementNotClosed) {
		t.Fatalf("Recompute open = %v, want ErrEngagementNotClosed", err)
	}
	if _, err := outcomes.Get(ctx, eng.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("open engagement gained a ledger row: %v, want ErrNotFound", err)
	}

	engagements.SetOutcomes(outcomes)
	if _, _, err := engagements.Abort(ctx, eng.ID, "", "alice", nil); err != nil {
		t.Fatalf("Abort = %v", err)
	}
	if o, err := outcomes.Recompute(ctx, eng.ID); err != nil || o.RecomputeCount != 1 {
		t.Errorf("Recompute aborted = (%+v, %v), want count 1", o, err)
	}
}

// TestEngagementOutcomeEmptyFailureCauseCountsUnexplained pins the pre-0073
// rule: a non-succeeded attempt whose failure_cause is ” (rows written before
// the value-set landed) counts under the canonical unexplained cause, not
// dropped.
func TestEngagementOutcomeEmptyFailureCauseCountsUnexplained(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	ctx := context.Background()
	engagements := NewEngagements(pool)
	engagements.SetTargets(NewTargets(pool))

	eng, err := engagements.Start(ctx, Engagement{Name: "empty-cause", Target: "empty-cause.example.com"})
	if err != nil {
		t.Fatalf("Start = %v", err)
	}
	auth, _, err := NewAuthorizations(pool).Create(ctx, CreateAuthorizationInput{Title: "sow", ClientName: "c", Document: []byte("x"), AttestedBy: "op"})
	if err != nil {
		t.Fatalf("create authorization: %v", err)
	}
	// The NOT VALID value-set check rejects new empty-cause failures; a
	// pre-0073 row predates it, so drop the check to write one.
	if _, err := pool.Exec(ctx, `ALTER TABLE harness.exploit_attempts DROP CONSTRAINT exploit_attempts_failure_cause_set_check`); err != nil {
		t.Fatalf("drop the failure-cause set check: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO harness.exploit_attempts
		(engagement_id, target_asset, technique, mode, outcome, failure_cause, authorization_id, finished_at)
		VALUES ($1, 'empty-cause.example.com', 'sqli', 'executed', 'failed', '', $2, now())`, eng.ID, auth.ID); err != nil {
		t.Fatalf("insert the pre-0073 attempt: %v", err)
	}

	_, ledger, err := engagements.FinishWithOutcome(ctx, eng.ID, "complete", nil, NewEngagementOutcomes(pool))
	if err != nil {
		t.Fatalf("FinishWithOutcome = %v", err)
	}
	if ledger.Attempts.ByFailureCause["unexplained"] != 1 {
		t.Errorf("failure causes = %v, want the empty cause counted as unexplained", ledger.Attempts.ByFailureCause)
	}
}

// TestEngagementOutcomeEmptySeverityUnknownBucket pins that a finding with an
// empty severity lands in an explicit unknown bucket instead of being dropped.
func TestEngagementOutcomeEmptySeverityUnknownBucket(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	ctx := context.Background()
	engagements := NewEngagements(pool)
	engagements.SetTargets(NewTargets(pool))

	eng, err := engagements.Start(ctx, Engagement{Name: "empty-sev", Target: "empty-sev.example.com"})
	if err != nil {
		t.Fatalf("Start = %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO harness.vulnerabilities
		(engagement_id, target_id, fingerprint, title, severity, status)
		VALUES ($1, $2, 'fp-empty-sev', 'no severity', '', 'open')`, eng.ID, eng.TargetID.UUID); err != nil {
		t.Fatalf("insert the empty-severity finding: %v", err)
	}

	_, ledger, err := engagements.FinishWithOutcome(ctx, eng.ID, "complete", nil, NewEngagementOutcomes(pool))
	if err != nil {
		t.Fatalf("FinishWithOutcome = %v", err)
	}
	if ledger.FindingsBySeverity["unknown"] != 1 {
		t.Errorf("severities = %v, want the empty severity in the unknown bucket", ledger.FindingsBySeverity)
	}
}

// TestEngagementOutcomeRetestScope pins the retest roll-up scope: the latest
// finished run per finding. Unfinished runs are not counted, and a finding
// re-checked across two finished runs is counted once, from its latest.
func TestEngagementOutcomeRetestScope(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	ctx := context.Background()
	engagements := NewEngagements(pool)
	engagements.SetTargets(NewTargets(pool))

	eng, err := engagements.Start(ctx, Engagement{Name: "retest-scope", Target: "retest-scope.example.com"})
	if err != nil {
		t.Fatalf("Start = %v", err)
	}
	fid, _, err := engagements.RecordFinding(ctx, RecordFindingInput{
		EngagementID: eng.ID, TargetID: eng.TargetID, Title: "x", Severity: "high", Fingerprint: "fp-rs",
	})
	if err != nil {
		t.Fatalf("RecordFinding = %v", err)
	}
	// Each run needs its own retest engagement (one run per engagement).
	startRetest := func(name string) Engagement {
		t.Helper()
		e, err := engagements.Start(ctx, Engagement{Name: name, Target: "retest-scope.example.com"})
		if err != nil {
			t.Fatalf("Start %s = %v", name, err)
		}
		return e
	}

	// An unfinished run with a result: it must not count.
	runningEng := startRetest("retest-scope-running")
	var runningRun int64
	if err := pool.QueryRow(ctx, `INSERT INTO harness.retest_runs
		(baseline_engagement_id, retest_engagement_id, status)
		VALUES ($1, $2, 'running') RETURNING id`, eng.ID, runningEng.ID).Scan(&runningRun); err != nil {
		t.Fatalf("insert running run: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO harness.retest_results
		(retest_run_id, finding_id, outcome, answered)
		VALUES ($1, $2, 'fixed', true)`, runningRun, fid); err != nil {
		t.Fatalf("insert running result: %v", err)
	}

	// Two finished runs: the earlier says fixed, the later still_vulnerable.
	firstEng := startRetest("retest-scope-first")
	secondEng := startRetest("retest-scope-second")
	var first, second int64
	if err := pool.QueryRow(ctx, `INSERT INTO harness.retest_runs
		(baseline_engagement_id, retest_engagement_id, status, finished_at)
		VALUES ($1, $2, 'finished', now() - interval '1 hour') RETURNING id`, eng.ID, firstEng.ID).Scan(&first); err != nil {
		t.Fatalf("insert first finished run: %v", err)
	}
	if err := pool.QueryRow(ctx, `INSERT INTO harness.retest_runs
		(baseline_engagement_id, retest_engagement_id, status, finished_at)
		VALUES ($1, $2, 'finished', now()) RETURNING id`, eng.ID, secondEng.ID).Scan(&second); err != nil {
		t.Fatalf("insert second finished run: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO harness.retest_results
		(retest_run_id, finding_id, outcome, answered)
		VALUES ($1, $2, 'fixed', true)`, first, fid); err != nil {
		t.Fatalf("insert first result: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO harness.retest_results
		(retest_run_id, finding_id, outcome, answered)
		VALUES ($1, $2, 'still_vulnerable', false)`, second, fid); err != nil {
		t.Fatalf("insert second result: %v", err)
	}

	_, ledger, err := engagements.FinishWithOutcome(ctx, eng.ID, "complete", nil, NewEngagementOutcomes(pool))
	if err != nil {
		t.Fatalf("FinishWithOutcome = %v", err)
	}
	if ledger.Retest == nil {
		t.Fatal("ledger has no retest")
	}
	if ledger.Retest.Runs != 2 {
		t.Errorf("runs = %d, want the two finished runs (not the running one)", ledger.Retest.Runs)
	}
	if ledger.Retest.Fixed != 0 || ledger.Retest.StillVulnerable != 1 {
		t.Errorf("retest = %+v, want the latest finished run's still_vulnerable, counted once", ledger.Retest)
	}
}
