package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"tester-harness/internal/cve"
)

// fndWant checks a fail-each run failed at least one statement of each kind.
func fndWant(t *testing.T, got map[string]int, kinds ...string) {
	t.Helper()
	for _, k := range kinds {
		if got[k] == 0 {
			t.Errorf("failed %v, want a %s among them", got, k)
		}
	}
}

// CVE imports and reads fail on every statement; an import is one
// transaction.
func TestFndCVEStoreFailEachStatement(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, _, eng := covbEngagement(t, "fndcve")
	cves := NewCVEs(pool)
	score := 9.8
	rec := cve.Record{ID: "CVE-2026-61001", SourceID: "OSV-1", Summary: "bad", Affected: []cve.Affected{{Vendor: "F5", Product: "NGINX", Constraint: "< 1.27.5"}},
		Severities: []cve.Severity{{Kind: "cvss_v3", Score: &score, Vector: "CVSS:3.1/AV:N"}}}
	if err := cves.Put(ctx, rec, CVEImport{Source: cve.FormatCVE5, SHA256: strings.Repeat("a", 64), ImportedBy: "op"}); err != nil {
		t.Fatal(err)
	}
	if err := NewExploitIntel(pool).PutKEV(ctx, []cve.KEVEntry{{CVE: rec.ID, Added: "2024-01-02"}}, "2026-01-01", strings.Repeat("b", 64)); err != nil {
		t.Fatal(err)
	}
	if err := NewCVEMatches(pool).Assert(ctx, CVEAssertion{EngagementID: eng.ID, CVE: rec.ID, Product: "nginx", Constraint: "< 1.28", AssertedBy: "agent"}); err != nil {
		t.Fatal(err)
	}
	f := withFaults(pool)

	t.Run("put", func(t *testing.T) {
		got := failEachStatement(t, pool, f, true, func(run int) error {
			r := rec
			r.Summary = fmt.Sprintf("summary %d", run)
			return cves.Put(ctx, r, CVEImport{Source: cve.FormatOSV, SHA256: strings.Repeat("c", 64), ImportedBy: "op"})
		})
		fndWant(t, got, stmtBegin, stmtExec, stmtCommit)
	})
	t.Run("get", func(t *testing.T) {
		got := failEachStatement(t, pool, f, true, func(int) error {
			d, err := cves.Get(ctx, rec.ID, eng.ID)
			if err == nil && (len(d.Sources) == 0 || len(d.Affected) == 0 || len(d.Severities) == 0 || len(d.Assertions) == 0 || d.Intel == nil) {
				return fmt.Errorf("detail = %+v, want every part", d)
			}
			return err
		})
		fndWant(t, got, stmtRow, stmtQuery, stmtQuery+" read")
	})
}

// A CVE match is correlated, dismissed, promoted and asserted with every
// statement failing in turn; a failure after a finding was recorded leaves the
// finding to be found again by its fingerprint.
func TestFndCVEMatchesFailEachStatement(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, _, eng := covbEngagement(t, "fndmatch")
	cves, matches, hosts := NewCVEs(pool), NewCVEMatches(pool), NewDiscoveredHosts(pool)
	host, err := hosts.UpsertHost(ctx, eng.ID, "198.51.100.1", "", "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hosts.UpsertService(ctx, host, 80, "tcp", "", "nginx 1.27.3", ""); err != nil {
		t.Fatal(err)
	}
	score := 9.8
	if err := cves.Put(ctx, cve.Record{ID: "CVE-2026-61002", Affected: []cve.Affected{{Vendor: "F5", Product: "NGINX", Constraint: ">= 1.27.0, < 1.27.5"}},
		Severities: []cve.Severity{{Kind: "cvss_v3", Score: &score, Vector: "CVSS:3.1/AV:N"}}},
		CVEImport{Source: cve.FormatCVE5, SHA256: strings.Repeat("a", 64)}); err != nil {
		t.Fatal(err)
	}
	if n, err := matches.Correlate(ctx, eng.ID); err != nil || n != 1 {
		t.Fatalf("correlate = %d, %v", n, err)
	}
	var matchID int64
	if err := pool.QueryRow(ctx, `SELECT id FROM harness.cve_matches WHERE engagement_id = $1`, eng.ID).Scan(&matchID); err != nil {
		t.Fatal(err)
	}
	f := withFaults(pool)
	// reopen puts the match back as it was, past the hook: a run that ended
	// after the decision leaves it decided.
	reopen := func() {
		if _, err := pool.Pool.Exec(ctx, `UPDATE harness.cve_matches SET status = 'open', decided_by = '', decision_note = '', finding_id = NULL, decided_at = NULL WHERE id = $1`, matchID); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("correlate", func(t *testing.T) {
		got := failEachStatement(t, pool, f, true, func(int) error {
			_, err := matches.Correlate(ctx, eng.ID)
			return err
		})
		fndWant(t, got, stmtQuery, stmtQuery+" read", stmtBegin, stmtExec, stmtCommit)
	})
	t.Run("get", func(t *testing.T) {
		got := failEachStatement(t, pool, f, true, func(int) error {
			_, err := matches.Get(ctx, eng.ID, matchID)
			return err
		})
		fndWant(t, got, stmtRow)
	})
	t.Run("dismiss", func(t *testing.T) {
		got := failEachStatement(t, pool, f, false, func(int) error {
			reopen()
			_, err := matches.Dismiss(ctx, eng.ID, matchID, "alice", "not exposed")
			return err
		})
		fndWant(t, got, stmtExec, stmtRow)
	})
	t.Run("promote", func(t *testing.T) {
		got := failEachStatement(t, pool, f, false, func(int) error {
			reopen()
			m, err := matches.Promote(ctx, eng.ID, matchID, "alice")
			if err == nil && (m.Status != "promoted" || m.FindingID == nil) {
				return fmt.Errorf("match = %+v, want promoted to a finding", m)
			}
			return err
		})
		fndWant(t, got, stmtRow, stmtExec, stmtBegin, stmtCommit)
		var n int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM harness.vulnerabilities WHERE engagement_id = $1`, eng.ID).Scan(&n); err != nil || n != 1 {
			t.Errorf("findings after the promotions = %d, %v; want the one, found again by its fingerprint", n, err)
		}
	})
	t.Run("assert", func(t *testing.T) {
		got := failEachStatement(t, pool, f, true, func(int) error {
			return matches.Assert(ctx, CVEAssertion{EngagementID: eng.ID, CVE: "CVE-2026-61003", Product: "nginx", Constraint: "< 1.28", AssertedBy: "agent"})
		})
		fndWant(t, got, stmtExec)
	})
	t.Run("decided matches stay decided", func(t *testing.T) {
		reopen()
		if _, err := matches.Dismiss(ctx, eng.ID, matchID, "alice", "no"); err != nil {
			t.Fatal(err)
		}
		if _, err := matches.Dismiss(ctx, eng.ID, matchID, "alice", "again"); !errors.Is(err, ErrMatchTriaged) {
			t.Errorf("second dismissal = %v", err)
		}
		if _, err := matches.Dismiss(ctx, eng.ID, matchID+1000, "alice", "no"); !errors.Is(err, ErrNotFound) {
			t.Errorf("dismissing an unknown match = %v", err)
		}
	})
}

// A retest is opened, read and recorded with every statement failing in turn;
// opening one is a single transaction.
func TestFndRetestRunsFailEachStatement(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	fx := newRetestFixture(t, "fndretest")
	store := fx.store
	pending, _ := fx.open(t)
	if err := store.Record(ctx, RetestResult{RunID: pending.ID, FindingID: fx.finding, Outcome: RetestOutcomeStillVulnerable, Detail: "still open",
		Proof: json.RawMessage(`{"ok":true}`), ExecutionIDs: []string{"e1"}}); err != nil {
		t.Fatal(err)
	}
	f := withFaults(fx.pool)

	t.Run("open", func(t *testing.T) {
		got := failEachStatement(t, fx.pool, f, true, func(int) error {
			_, _, err := store.Open(ctx, OpenRetest{BaselineID: fx.baseline.ID, Document: json.RawMessage(`{"scope": {"hostnames": ["agent.example.com"]}}`), Narrative: "retest", RequestedBy: "op"})
			return err
		})
		fndWant(t, got, stmtBegin, stmtRow, stmtCommit)
	})
	t.Run("reads", func(t *testing.T) {
		got := failEachStatement(t, fx.pool, f, true, func(int) error {
			if _, err := store.PendingFor(ctx, pending.RetestEngagementID); err != nil {
				return err
			}
			if _, err := store.Get(ctx, pending.ID); err != nil {
				return err
			}
			res, err := store.Results(ctx, pending.ID)
			if err == nil && len(res) != 1 {
				return fmt.Errorf("results = %+v", res)
			}
			return err
		})
		fndWant(t, got, stmtRow, stmtQuery, stmtQuery+" read")
	})
	t.Run("record", func(t *testing.T) {
		got := failEachStatement(t, fx.pool, f, true, func(run int) error {
			return store.Record(ctx, RetestResult{RunID: pending.ID, FindingID: fx.finding, Outcome: RetestOutcomeStillVulnerable, Detail: fmt.Sprintf("run %d", run)})
		})
		fndWant(t, got, stmtExec)
	})
	t.Run("interrupt", func(t *testing.T) {
		if _, err := fx.pool.Pool.Exec(ctx, `UPDATE harness.retest_runs SET status = $2 WHERE id = $1`, pending.ID, RetestRunning); err != nil {
			t.Fatal(err)
		}
		got := failEachStatement(t, fx.pool, f, true, func(int) error {
			n, err := store.Interrupt(ctx)
			if err == nil && n != 1 {
				return fmt.Errorf("interrupted %d runs, want 1", n)
			}
			return err
		})
		fndWant(t, got, stmtExec)
	})
}

// An attempt and a payload record are written in one transaction with their
// evidence; a failure of any statement keeps none of it.
func TestFndAttemptAndPayloadFailEachStatement(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	attempts, pool, eng := seedAttemptFixture(t, "fndattempt")
	payloads := NewPayloadArtifacts(pool)
	authID := seedAuthorization(t, pool, strings.Repeat("e", 64))
	approvalID, planID := seedApproval(t, pool, eng.ID), seedPlan(t, pool, eng.ID)
	f := withFaults(pool)

	t.Run("attempt", func(t *testing.T) {
		got := failEachStatement(t, pool, f, true, func(int) error {
			_, err := attempts.Record(ctx, RecordAttemptInput{EngagementID: eng.ID, TargetAsset: "192.0.2.10:445", Technique: "probe",
				Mode: AttemptModeExecuted, Outcome: OutcomeSucceeded, PredicateKind: "output_matches", AuthorizationID: &authID,
				Evidence: []EvidenceBlob{exchangeBlob("a")}})
			return err
		})
		fndWant(t, got, stmtBegin, stmtRow, stmtExec, stmtCommit)
	})
	t.Run("payload", func(t *testing.T) {
		in := builtInput(eng.ID, authID, approvalID, planID)
		blob := exchangeBlob("b")
		in.Artifact = &blob
		got := failEachStatement(t, pool, f, true, func(int) error {
			_, err := payloads.Record(ctx, in)
			return err
		})
		fndWant(t, got, stmtBegin, stmtRow, stmtExec, stmtCommit)
	})
}

// Values a record cannot encode, or stores as something else, read back as
// empty rather than failing the record.
func TestFndAttemptAndPayloadTolerateOddValues(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	attempts, pool, eng := seedAttemptFixture(t, "fndodd")
	payloads := NewPayloadArtifacts(pool)
	authID := seedAuthorization(t, pool, strings.Repeat("f", 64))

	att, err := attempts.Record(ctx, RecordAttemptInput{EngagementID: eng.ID, TargetAsset: "a", Technique: "t", Mode: AttemptModeDryRun,
		Outcome: OutcomePlanned, Params: map[string]any{"bad": make(chan int)}})
	if err != nil || len(att.Params) != 0 {
		t.Fatalf("an unencodable param = %+v, %v", att, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE harness.exploit_attempts SET params = '[1]'::jsonb WHERE id = $1`, att.ID); err != nil {
		t.Fatal(err)
	}
	got, err := attempts.Get(ctx, att.ID)
	if err != nil || len(got.Params) != 0 {
		t.Errorf("odd stored values read as %+v, %v", got, err)
	}

	in := builtInput(eng.ID, authID, seedApproval(t, pool, eng.ID), seedPlan(t, pool, eng.ID))
	in.Options, in.Deconfliction = map[string]any{"bad": make(chan int)}, map[string]any{"bad": make(chan int)}
	if rec, err := payloads.Record(ctx, in); err != nil || len(rec.Options) != 0 || len(rec.Deconfliction) != 0 {
		t.Errorf("an unencodable option = %+v, %v", rec, err)
	}
}
