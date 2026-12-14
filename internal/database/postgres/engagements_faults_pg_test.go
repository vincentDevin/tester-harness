package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"tester-harness/internal/events"
	"tester-harness/internal/sandbox"
)

func roeEngagementAudit(e Engagement) []events.ActivityEvent {
	return []events.ActivityEvent{{Type: events.TypeRoESigned, Source: events.SourceOperator, EngagementID: e.ID, Title: "change"}}
}

func roeAuthorizationAudit(a Authorization) []events.ActivityEvent {
	return []events.ActivityEvent{{Type: events.TypeRoESigned, Source: events.SourceOperator, Title: fmt.Sprintf("authorization %d", a.ID)}}
}

func TestRoeEngagementStateFaults(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRoEFixture(t)
	held := f.start(t, "roe-held", EngagementInProgress)
	fs := withFaults(f.pool)

	t.Run("hold", func(t *testing.T) {
		got := failEachStatement(t, f.pool, fs, true, func(int) error {
			_, err := f.engs.Hold(ctx, held.ID, "pause", "alice", roeEngagementAudit)
			return err
		})
		for _, k := range []string{stmtBegin, stmtRow, stmtCommit} {
			if got[k] == 0 {
				t.Errorf("failed %v, want a %s among them", got, k)
			}
		}
	})
	t.Run("hold what is held", func(t *testing.T) {
		// The lookup that says why nothing was updated fails too.
		got := failEachStatement(t, f.pool, fs, true, func(int) error {
			_, err := f.engs.Hold(ctx, held.ID, "again", "alice", nil)
			if errors.Is(err, ErrEngagementHeld) {
				return nil
			}
			return err
		})
		if got[stmtRow] < 2 {
			t.Errorf("failed %v, want the update and the lookup", got)
		}
	})
	t.Run("release", func(t *testing.T) {
		failEachStatement(t, f.pool, fs, true, func(int) error {
			_, err := f.engs.Release(ctx, held.ID, roeEngagementAudit)
			return err
		})
	})
	t.Run("abort", func(t *testing.T) {
		failEachStatement(t, f.pool, fs, true, func(int) error {
			_, _, err := f.engs.Abort(ctx, held.ID, "stop", "alice", roeEngagementAudit)
			return err
		})
		if e, err := f.engs.Get(ctx, held.ID); err != nil || e.Status != EngagementAborted {
			t.Errorf("after abort = %+v, %v", e, err)
		}
	})
}

func TestRoeEngagementReadFaults(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRoEFixture(t)
	f.start(t, "roe-list-a", EngagementInProgress)
	f.start(t, "roe-list-b", EngagementPlanned)
	targets := NewTargets(f.pool)
	fs := withFaults(f.pool)

	t.Run("list", func(t *testing.T) {
		got := failEachStatement(t, f.pool, fs, true, func(int) error {
			_, _, err := f.engs.List(ctx, "", "", nil, 10, 0)
			return err
		})
		if got[stmtRow] == 0 || got[stmtQuery+" read"] == 0 {
			t.Errorf("failed %v, want a row and a query read", got)
		}
	})
	t.Run("find or create a target", func(t *testing.T) {
		got := failEachStatement(t, f.pool, fs, true, func(run int) error {
			_, err := targets.FindOrCreateByName(ctx, fmt.Sprintf("roe-find%d.example.com", run))
			return err
		})
		if got[stmtRow] < 2 {
			t.Errorf("failed %v, want the lookup and the insert", got)
		}
	})
}

func TestRoeFindingFaults(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRoEFixture(t)
	older, err := f.engs.Start(ctx, Engagement{Name: "roe-older", Target: "roe-findings.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	newer, err := f.engs.Start(ctx, Engagement{Name: "roe-newer", Target: "roe-findings.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	record := func(eng Engagement, fp, severity, status string) error {
		_, err := f.engs.RecordFindingOutcome(ctx, RecordFindingInput{EngagementID: eng.ID, TargetID: eng.TargetID, Title: fp,
			Severity: severity, Fingerprint: fp, Status: status})
		return err
	}
	if err := record(older, "dismissed-fp", "high", "false_positive"); err != nil {
		t.Fatal(err)
	}
	if err := record(newer, "rerecorded-fp", "high", ""); err != nil {
		t.Fatal(err)
	}
	if err := record(newer, "second-fp", "low", ""); err != nil {
		t.Fatal(err)
	}
	var from, to int64
	if err := f.pool.QueryRow(ctx, `SELECT min(id), max(id) FROM harness.vulnerabilities WHERE engagement_id = $1`, newer.ID).Scan(&from, &to); err != nil {
		t.Fatal(err)
	}
	fs := withFaults(f.pool)

	t.Run("inherit a dismissal", func(t *testing.T) {
		got := failEachStatement(t, f.pool, fs, true, func(int) error {
			return record(newer, "dismissed-fp", "high", "")
		})
		for _, k := range []string{stmtBegin, stmtRow, stmtExec, stmtCommit} {
			if got[k] == 0 {
				t.Errorf("failed %v, want a %s among them", got, k)
			}
		}
	})
	t.Run("record again at another severity", func(t *testing.T) {
		got := failEachStatement(t, f.pool, fs, true, func(int) error {
			return record(newer, "rerecorded-fp", "low", "")
		})
		if got[stmtRow] < 2 {
			t.Errorf("failed %v, want the insert and the history event", got)
		}
	})
	t.Run("link findings", func(t *testing.T) {
		got := failEachStatement(t, f.pool, fs, true, func(int) error {
			_, err := f.engs.LinkFindings(ctx, newer.ID, from, to, "leads_to", "chain")
			return err
		})
		if got[stmtRow] < 2 {
			t.Errorf("failed %v, want the check and the insert", got)
		}
	})
}

func TestRoeSetAuthorizationFaults(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRoEFixture(t)
	eng := f.start(t, "roe-attach", EngagementInProgress)
	auth := f.scopedAuthorization(t, "roe-attach", &sandbox.TargetScope{Hostnames: []string{".example.com"}})
	fs := withFaults(f.pool)

	// The engagement is read back before the attach commits: a failure
	// anywhere leaves it as it was.
	got := failEachStatement(t, f.pool, fs, true, func(int) error {
		_, _, err := f.engs.SetAuthorization(ctx, eng.ID, auth.ID, func(*int64) []events.ActivityEvent {
			return roeEngagementAudit(eng)
		})
		return err
	})
	for _, k := range []string{stmtBegin, stmtRow, stmtExec, stmtCommit} {
		if got[k] == 0 {
			t.Errorf("failed %v, want a %s among them", got, k)
		}
	}
}

func TestRoeAuthorizationFaults(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRoEFixture(t)
	scope := sandbox.TargetScope{Hostnames: []string{".example.com"}}
	fs := withFaults(f.pool)

	t.Run("create", func(t *testing.T) {
		got := failEachStatement(t, f.pool, fs, true, func(int) error {
			_, created, err := f.auths.Create(ctx, CreateAuthorizationInput{Title: "SOW", ClientName: "Example Corp",
				Document: []byte("fault letter"), AttestedBy: "op", Scope: &scope, Audit: roeAuthorizationAudit})
			if err == nil && !created {
				t.Error("created = false")
			}
			return err
		})
		for _, k := range []string{stmtBegin, stmtRow, stmtCommit} {
			if got[k] == 0 {
				t.Errorf("failed %v, want a %s among them", got, k)
			}
		}
	})
	t.Run("record a late scope", func(t *testing.T) {
		auth, _, err := f.auths.Create(ctx, CreateAuthorizationInput{Title: "SOW", ClientName: "Example Corp",
			Document: []byte("late scope letter"), AttestedBy: "op"})
		if err != nil {
			t.Fatal(err)
		}
		got := failEachStatement(t, f.pool, fs, true, func(int) error {
			_, err := f.auths.RecordScope(ctx, RecordScopeInput{AuthorizationID: auth.ID, Scope: scope, AttestedBy: "op",
				Audit: roeAuthorizationAudit})
			return err
		})
		for _, k := range []string{stmtBegin, stmtRow, stmtCommit} {
			if got[k] == 0 {
				t.Errorf("failed %v, want a %s among them", got, k)
			}
		}
	})
	t.Run("an unreadable stored record", func(t *testing.T) {
		a, _, err := f.auths.Create(ctx, CreateAuthorizationInput{Title: "SOW", ClientName: "Example Corp",
			Document: []byte("corrupt letter"), AttestedBy: "op"})
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range []struct{ corrupt, reset, want string }{
			{`scope = '"x"', scope_source = 'upload'`, `scope = NULL, scope_source = ''`, "stored scope"},
			{`scope = '{"hostnames":["a.example.com"]}', scope_source = 'upload', program = '"x"', program_format = 'x', program_parser_version = 1`,
				`program = NULL, program_format = '', program_parser_version = 0, scope = NULL, scope_source = ''`, "stored program"},
		} {
			if _, err := f.pool.Exec(ctx, `UPDATE harness.authorizations SET `+c.corrupt+` WHERE id = $1`, a.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := f.auths.Get(ctx, a.ID); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("Get with %s corrupt = %v, want %q", c.want, err, c.want)
			}
			if _, err := f.pool.Exec(ctx, `UPDATE harness.authorizations SET `+c.reset+` WHERE id = $1`, a.ID); err != nil {
				t.Fatal(err)
			}
		}
	})
}

func TestRoeAuthorizationSignedScopeFaults(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newSignoffFixture(t, "roe-signed-scope")
	scope := sandbox.TargetScope{Hostnames: []string{".example.com"}}
	auth := f.scopedAuthorization(t, "roe-signed-scope", nil)
	p, err := f.auths.PrepareScope(ctx, PrepareScopeInput{AuthorizationID: auth.ID, Operator: "alice", KeyID: f.keyID,
		Attestation: "scope reviewed", Scope: scope})
	if err != nil {
		t.Fatal(err)
	}
	env := mustSign(t, f.priv, p.Statement)
	fs := withFaults(f.pool)

	failEachStatement(t, f.pool, fs, true, func(int) error {
		_, err := f.auths.PrepareScope(ctx, PrepareScopeInput{AuthorizationID: auth.ID, Operator: "alice", KeyID: f.keyID,
			Attestation: "scope reviewed", Scope: scope})
		return err
	})

	got := failEachStatement(t, f.pool, fs, true, func(int) error {
		_, err := f.auths.RecordScope(ctx, RecordScopeInput{AuthorizationID: auth.ID, Scope: scope, Envelope: &env,
			RequireSignature: true, Audit: roeAuthorizationAudit})
		return err
	})
	for _, k := range []string{stmtBegin, stmtRow, stmtExec, stmtCommit} {
		if got[k] == 0 {
			t.Errorf("failed %v, want a %s among them", got, k)
		}
	}
	if a, err := f.auths.Get(ctx, auth.ID); err != nil || a.ScopeSignoffID == nil {
		t.Errorf("after the signed scope = %+v, %v", a, err)
	}
}
