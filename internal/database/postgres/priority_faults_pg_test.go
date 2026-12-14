package postgres

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"tester-harness/internal/assets"
	"tester-harness/internal/catalogue"
	"tester-harness/internal/cve"
	"tester-harness/internal/findings"
	"tester-harness/internal/priority"
	"tester-harness/internal/sandbox"
)

// fndSHA is a sample sha-256 digest.
const fndSHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

const fndVector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"

// fndPriorityFixture is an engagement with one finding that names a CVE and a
// target, so every signal the priority engine reads has something to read.
type fndPriorityFixture struct {
	pool *Pool
	engs *Engagements
	eng  Engagement
	fp   *FindingPriority
	id   int64
}

func fndNewPriorityFixture(t *testing.T) fndPriorityFixture {
	t.Helper()
	ctx := context.Background()
	pool, engs, eng := covbEngagement(t, "fndprio")
	id, _, err := engs.RecordFinding(ctx, RecordFindingInput{EngagementID: eng.ID, TargetID: eng.TargetID,
		Title: "Unpatched SMB, CVE-2017-0144", Severity: "high", Fingerprint: "fp-fnd-prio", CVSSVector: fndVector,
		Evidence: map[string]any{"target": "app.example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewExploitCatalogue(pool).Replace(ctx, catalogue.SourceMetasploit, sampleEntries("6.5.2@sha256:fnd")); err != nil {
		t.Fatal(err)
	}
	if err := NewExploitIntel(pool).PutKEV(ctx, []cve.KEVEntry{{CVE: "CVE-2017-0144", Added: "2022-01-02"}}, "2026-01-01", fndSHA); err != nil {
		t.Fatal(err)
	}
	classes := []assets.Class{{Match: sandbox.Targets{Hostnames: []string{"app.example.com"}}, Criticality: assets.High}}
	if _, err := NewAssetClasses(pool).ReplaceForEngagement(ctx, eng.ID, classes); err != nil {
		t.Fatal(err)
	}
	return fndPriorityFixture{pool: pool, engs: engs, eng: eng, fp: NewFindingPriority(pool), id: id}
}

// The priority store decides from every signal it reads, appends only real
// changes and names which inputs moved.
func TestFndFindingPriorityDecisions(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	fx := fndNewPriorityFixture(t)

	if NewFindingPriority(nil) != nil {
		t.Error("a nil pool should give a nil store")
	}
	first, err := fx.fp.Recompute(ctx, fx.id)
	if err != nil {
		t.Fatal(err)
	}
	if !first.First || first.Current.Inputs.Exploitation != priority.ExploitationActive || first.Current.Inputs.Asset == "" {
		t.Fatalf("first decision = %+v, want one read from the known-exploited CVE and the asset class", first.Current)
	}

	// Another vector and a retired known-exploited entry move the inputs.
	if _, err := fx.pool.Exec(ctx, `UPDATE harness.vulnerabilities SET cvss_vector = $2 WHERE id = $1`,
		fx.id, "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:H/I:H/A:H"); err != nil {
		t.Fatal(err)
	}
	if err := NewExploitIntel(fx.pool).PutKEV(ctx, []cve.KEVEntry{{CVE: "CVE-2000-0001"}}, "", fndSHA); err != nil {
		t.Fatal(err)
	}
	if _, err := NewAssetClasses(fx.pool).ReplaceForEngagement(ctx, fx.eng.ID, nil); err != nil {
		t.Fatal(err)
	}
	second, err := fx.fp.Recompute(ctx, fx.id)
	if err != nil {
		t.Fatal(err)
	}
	if !second.Changed || second.Previous == nil || len(second.ChangedInputs) < 2 || !slices.Contains(second.ChangedInputs, "exploitation") {
		t.Errorf("second decision = %+v, want several inputs moved", second)
	}
	if got := changedInputs(priority.Inputs{Automatable: "yes", Impact: "total", Asset: "high"},
		priority.Inputs{Automatable: "no", Impact: "partial", Asset: "low"}); !slices.Equal(got, []string{"automatable", "impact", "asset"}) {
		t.Errorf("changedInputs = %v", got)
	}

	var nilStore *FindingPriority
	if _, err := nilStore.Recompute(ctx, fx.id); err == nil {
		t.Error("a nil store decided")
	}
	if _, err := nilStore.RecomputeEngagement(ctx, fx.eng.ID); err == nil {
		t.Error("a nil store recomputed an engagement")
	}
	if _, err := nilStore.LatestFor(ctx, fx.id); err == nil {
		t.Error("a nil store read a decision")
	}
	if _, err := nilStore.HistoryFor(ctx, fx.id, 0); err == nil {
		t.Error("a nil store read a history")
	}
	if _, err := nilStore.Queue(ctx, fx.eng.ID); err == nil {
		t.Error("a nil store read a queue")
	}
}

// A stored tuple that is not an input tuple is an error on read, not a zero
// decision.
func TestFndFindingPriorityRejectsCorruptTuple(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	fx := fndNewPriorityFixture(t)
	if _, err := fx.pool.Exec(ctx, `INSERT INTO harness.finding_priority (finding_id, outcome, input_tuple, matched_rule, policy_version)
		VALUES ($1, 'act', '"x"'::jsonb, 'r', 'v')`, fx.id); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.fp.LatestFor(ctx, fx.id); err == nil || !strings.Contains(err.Error(), "decode input tuple") {
		t.Errorf("LatestFor = %v", err)
	}
	if _, err := fx.fp.HistoryFor(ctx, fx.id, 0); err == nil {
		t.Error("HistoryFor read a corrupt tuple")
	}
}

// Every statement of a recompute, single or bulk, fails in turn.
func TestFndFindingPriorityFailEachStatement(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	fx := fndNewPriorityFixture(t)
	authID := seedAuthorization(t, fx.pool, strings.Repeat("d", 64))
	if _, err := NewExploitAttempts(fx.pool).Record(ctx, RecordAttemptInput{EngagementID: fx.eng.ID, FindingID: &fx.id, TargetAsset: "192.0.2.9:22",
		Technique: "probe", Mode: AttemptModeExecuted, Outcome: OutcomeSucceeded, PredicateKind: "session_opened", AuthorizationID: &authID}); err != nil {
		t.Fatal(err)
	}
	f := withFaults(fx.pool)
	check := func(t *testing.T, got map[string]int) {
		t.Helper()
		if got[stmtRow] == 0 || got[stmtQuery] == 0 {
			t.Errorf("failed %v, want rows and queries among them", got)
		}
	}

	// A read fault on an empty result never fires and lets the run finish, so
	// each run starts with no decision, past the hook, to reach the insert.
	fresh := func() {
		if _, err := fx.pool.Pool.Exec(ctx, `DELETE FROM harness.finding_priority`); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("recompute", func(t *testing.T) {
		got := failEachStatement(t, fx.pool, f, false, func(int) error {
			fresh()
			ch, err := fx.fp.Recompute(ctx, fx.id)
			if err == nil && !ch.First {
				return fmt.Errorf("decision = %+v, want a first one", ch)
			}
			return err
		})
		check(t, got)
	})
	for _, c := range []struct {
		name string
		op   func() ([]PriorityChange, error)
	}{
		{"engagement", func() ([]PriorityChange, error) { return fx.fp.RecomputeEngagement(ctx, fx.eng.ID) }},
		{"target", func() ([]PriorityChange, error) { return fx.fp.RecomputeTarget(ctx, fx.eng.TargetID.UUID) }},
		{"naming CVEs", func() ([]PriorityChange, error) { return fx.fp.RecomputeNamingCVEs(ctx) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := failEachStatement(t, fx.pool, f, false, func(int) error {
				fresh()
				moved, err := c.op()
				if err == nil && len(moved) != 1 {
					return fmt.Errorf("the bulk recompute moved %d", len(moved))
				}
				return err
			})
			check(t, got)
		})
	}
	t.Run("latest and history", func(t *testing.T) {
		got := failEachStatement(t, fx.pool, f, true, func(int) error {
			if _, err := fx.fp.LatestFor(ctx, fx.id); err != nil {
				return err
			}
			_, err := fx.fp.HistoryFor(ctx, fx.id, 5)
			return err
		})
		if got[stmtRow] == 0 || got[stmtQuery] == 0 || got[stmtQuery+" read"] == 0 {
			t.Errorf("failed %v", got)
		}
	})
}

// The queue ranks decided findings by outcome then severity, lists undecided
// ones apart and counts the ones set aside.
func TestFndPriorityQueue(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, engs, eng := covbEngagement(t, "fndqueue")
	fp := NewFindingPriority(pool)
	record := func(title, severity, fingerprint, vector string) int64 {
		t.Helper()
		id, _, err := engs.RecordFinding(ctx, RecordFindingInput{EngagementID: eng.ID, TargetID: eng.TargetID,
			Title: title, Severity: severity, Fingerprint: fingerprint, CVSSVector: vector})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	low := record("Verbose banner", "LOW", "fp-q-low", "CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N")
	rce := record("RCE", "CRITICAL", "fp-q-rce", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
	pending := record("Open redirect", "MEDIUM", "fp-q-pending", "")
	dismissed := record("Self-XSS", "LOW", "fp-q-dismissed", "")
	// Equal decisions rank by severity, then by id.
	sameA := record("Weak cipher", "MEDIUM", "fp-q-a", "CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N")
	sameB := record("Weak hash", "MEDIUM", "fp-q-b", "CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N")
	for _, id := range []int64{low, rce, dismissed, sameA, sameB} {
		if _, err := fp.Recompute(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := engs.Triage(ctx, dismissed, TriageInput{To: findings.FalsePositive, ActorKind: findings.ActorOperator, Actor: "alice", Note: "victim only"}); err != nil {
		t.Fatal(err)
	}
	if _, err := engs.ChangeFinding(ctx, pending, FindingChange{Owner: strp("Web team"), DueDate: strp("2030-01-31"), By: "alice"}); err != nil {
		t.Fatal(err)
	}

	q, err := fp.Queue(ctx, eng.ID)
	if err != nil {
		t.Fatal(err)
	}
	if q.EngagementID != eng.ID || q.Closed != 1 || len(q.Findings) != 4 || len(q.Unprioritized) != 1 {
		t.Fatalf("queue = %+v", q)
	}
	for i := 1; i < len(q.Findings); i++ {
		a, b := q.Findings[i-1], q.Findings[i]
		switch {
		case a.Outcome.Rank() != b.Outcome.Rank():
			if a.Outcome.Rank() < b.Outcome.Rank() {
				t.Errorf("%d (%s) ranked before %d (%s)", a.FindingID, a.Outcome, b.FindingID, b.Outcome)
			}
		case findings.SeverityRank(a.Severity) != findings.SeverityRank(b.Severity):
			if findings.SeverityRank(a.Severity) < findings.SeverityRank(b.Severity) {
				t.Errorf("%d (%s) ranked before %d (%s)", a.FindingID, a.Severity, b.FindingID, b.Severity)
			}
		case a.FindingID > b.FindingID:
			t.Errorf("equal findings %d and %d out of id order", a.FindingID, b.FindingID)
		}
	}
	first := q.Findings[0]
	if first.FindingID != rce ||
		first.Rationale == "" || first.MatchedRule == "" || first.PolicyVersion == "" || first.ComputedAt.IsZero() || first.Status != findings.Open {
		t.Errorf("ranked = %+v", q.Findings)
	}
	if u := q.Unprioritized[0]; u.FindingID != pending || u.Owner != "Web team" || u.DueDate != "2030-01-31" || u.Outcome != "" {
		t.Errorf("unprioritized = %+v", u)
	}
	if n := q.Counts["act"] + q.Counts["attend"] + q.Counts["track"]; n != 4 || q.Counts[string(first.Outcome)] == 0 {
		t.Errorf("counts = %v", q.Counts)
	}

	// Fail each statement: every one comes back as an error.
	f := withFaults(pool)
	got := failEachStatement(t, pool, f, true, func(int) error {
		_, err := fp.Queue(ctx, eng.ID)
		return err
	})
	if got[stmtRow] == 0 || got[stmtQuery] == 0 || got[stmtQuery+" read"] == 0 {
		t.Errorf("failed %v", got)
	}
}

// The known-exploited and exploit-score stores, and the catalogue import,
// fail on every statement they send.
func TestFndExploitFeedsFailEachStatement(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool := newTestPool(t)
	intel, cat := NewExploitIntel(pool), NewExploitCatalogue(pool)
	if _, err := cat.Replace(ctx, catalogue.SourceMetasploit, sampleEntries("v1")); err != nil {
		t.Fatal(err)
	}
	if err := intel.PutKEV(ctx, []cve.KEVEntry{{CVE: "CVE-2017-0144", Added: "2022-01-02"}}, "2026-01-01", fndSHA); err != nil {
		t.Fatal(err)
	}
	if err := intel.PutEPSS(ctx, []cve.EPSSEntry{{CVE: "CVE-2017-0144", EPSS: 0.5, Percentile: 0.9}}, "2026-01-02", fndSHA); err != nil {
		t.Fatal(err)
	}
	f := withFaults(pool)

	t.Run("kev", func(t *testing.T) {
		got := failEachStatement(t, pool, f, true, func(int) error {
			return intel.PutKEV(ctx, []cve.KEVEntry{{CVE: "CVE-2019-0001", Added: "2023-05-06"}}, "2026-02-01", fndSHA)
		})
		if got[stmtBegin] == 0 || got[stmtExec] == 0 || got[stmtCommit] == 0 {
			t.Errorf("failed %v", got)
		}
	})
	t.Run("epss", func(t *testing.T) {
		got := failEachStatement(t, pool, f, true, func(int) error {
			return intel.PutEPSS(ctx, []cve.EPSSEntry{{CVE: "CVE-2017-0144", EPSS: 0.5, Percentile: 0.9}}, "2026-02-01", fndSHA)
		})
		if got[stmtExec] == 0 {
			t.Errorf("failed %v", got)
		}
	})
	t.Run("known exploited", func(t *testing.T) {
		got := failEachStatement(t, pool, f, true, func(int) error {
			_, err := intel.KnownExploited(ctx, []string{"CVE-2019-0001"})
			return err
		})
		if got[stmtQuery] == 0 || got[stmtQuery+" read"] == 0 {
			t.Errorf("failed %v", got)
		}
	})
	t.Run("epss scores", func(t *testing.T) {
		got := failEachStatement(t, pool, f, true, func(int) error {
			_, err := intel.EPSSScores(ctx, []string{"CVE-2017-0144"})
			return err
		})
		if got[stmtQuery] == 0 || got[stmtQuery+" read"] == 0 {
			t.Errorf("failed %v", got)
		}
	})
	t.Run("snapshots", func(t *testing.T) {
		got := failEachStatement(t, pool, f, true, func(int) error {
			_, _, err := intel.Snapshots(ctx)
			return err
		})
		if got[stmtRow] == 0 {
			t.Errorf("failed %v", got)
		}
	})
	t.Run("catalogue import", func(t *testing.T) {
		got := failEachStatement(t, pool, f, true, func(int) error {
			_, err := cat.Replace(ctx, catalogue.SourceMetasploit, sampleEntries("v2"))
			return err
		})
		if got[stmtBegin] == 0 || got[stmtRow] == 0 || got[stmtExec] == 0 || got[stmtBatch] == 0 || got[stmtBatch+" read"] == 0 || got[stmtCommit] == 0 {
			t.Errorf("failed %v", got)
		}
	})
}
