package postgres

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"tester-harness/internal/catalogue"
	"tester-harness/internal/events"
	"tester-harness/internal/sandbox"
)

// roeRichDoc installs rules, an asset class, a campaign technique and a
// planned exploit, so signing touches every table it writes.
const roeRichDoc = `{"scope":{"hostnames":["agent.example.com"]},"opsec":"stealth",
	"tools":[{"match_type":"tool","pattern":"hydra","action":"deny"}],
	"assets":[{"match":{"hostnames":["agent.example.com"]},"criticality":"high"}],
	"campaign":[{"technique":"T1190","rationale":"public app"}],
	"exploits":[{"technique":"exploit/test/module"}]}`

const roeStrictDoc = `{"scope":{"hostnames":["agent.example.com"]},
	"tools":[{"match_type":"tool","pattern":"hydra","action":"deny"}],
	"assets":[{"match":{"hostnames":["agent.example.com"]},"criticality":"high"}],
	"campaign":[{"technique":"T1190"}],
	"exploits":[{"technique":"exploit/test/module"}],
	"approvals":{"separation_of_duties":true}}`

// roeCatalogue gives the plan's exploit module a catalogue entry.
func roeCatalogue(t *testing.T, p *Pool) {
	t.Helper()
	if _, err := p.Exec(context.Background(), `INSERT INTO harness.exploit_catalogue (catalogue, catalogue_version, module)
		VALUES ($1, '6.4.0', 'exploit/test/module')`, catalogue.SourceMetasploit); err != nil {
		t.Fatal(err)
	}
}

func roeAudit(o SignedRoE) []events.ActivityEvent {
	return []events.ActivityEvent{{Type: events.TypeRoESigned, Source: events.SourceOperator, EngagementID: o.Engagement.ID, Title: "signed"}}
}

func TestRoeDraftFaults(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRoEFixture(t)
	eng := f.start(t, "roe-draft-faults", EngagementPlanned)
	fs := withFaults(f.pool)

	t.Run("open a draft", func(t *testing.T) {
		got := failEachStatement(t, f.pool, fs, true, func(int) error {
			_, err := f.roes.SaveDraft(ctx, eng.ID, json.RawMessage(signableRoE), "first", "agent")
			return err
		})
		for _, k := range []string{stmtBegin, stmtRow, stmtCommit} {
			if got[k] == 0 {
				t.Errorf("failed %v, want a %s among them", got, k)
			}
		}
	})
	t.Run("replace the draft", func(t *testing.T) {
		got := failEachStatement(t, f.pool, fs, true, func(int) error {
			_, err := f.roes.SaveDraft(ctx, eng.ID, json.RawMessage(signableRoE), "second", "agent")
			return err
		})
		if got[stmtRow] == 0 {
			t.Errorf("failed %v, want a row", got)
		}
	})
	t.Run("read", func(t *testing.T) {
		got := failEachStatement(t, f.pool, fs, true, func(int) error {
			if _, err := f.roes.Draft(ctx, eng.ID); err != nil {
				return err
			}
			_, err := f.roes.Versions(ctx, eng.ID)
			return err
		})
		if got[stmtQuery+" read"] == 0 {
			t.Errorf("failed %v, want a query read", got)
		}
	})
}

func TestRoeSignFaults(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRoEFixture(t)
	roeCatalogue(t, f.pool)
	eng := f.start(t, "roe-sign-faults", EngagementPlanned)
	auth := f.scopedAuthorization(t, "roe-sign-faults", &sandbox.TargetScope{Hostnames: []string{".example.com"}})
	if _, _, err := f.engs.SetAuthorization(ctx, eng.ID, auth.ID, nil); err != nil {
		t.Fatal(err)
	}
	// Version 1 is in force, so signing version 2 supersedes it and replaces
	// what it installed.
	for _, narr := range []string{"v1", "v2"} {
		if _, err := f.roes.SaveDraft(ctx, eng.ID, json.RawMessage(roeRichDoc), narr, "agent"); err != nil {
			t.Fatal(err)
		}
		if narr == "v1" {
			if _, err := f.roes.Sign(ctx, SignRoEInput{EngagementID: eng.ID, SignedBy: "op", Attestation: "ok"}); err != nil {
				t.Fatal(err)
			}
		}
	}
	fs := withFaults(f.pool)

	got := failEachStatement(t, f.pool, fs, true, func(int) error {
		_, err := f.roes.Sign(ctx, SignRoEInput{EngagementID: eng.ID, SignedBy: "op", Attestation: "reviewed",
			RequireAuthorization: true, Audit: roeAudit})
		return err
	})
	for _, k := range []string{stmtBegin, stmtRow, stmtExec, stmtCommit} {
		if got[k] == 0 {
			t.Errorf("failed %v, want a %s among them", got, k)
		}
	}
	cur, err := f.roes.Current(ctx, eng.ID)
	if err != nil || cur.Narrative != "v2" || cur.SignedBy != "op" {
		t.Fatalf("Current = %+v, %v; want version 2 signed", cur, err)
	}

	t.Run("exploit plan", func(t *testing.T) {
		attempts := NewExploitAttempts(f.pool)
		authID := seedAuthorization(t, f.pool, strings.Repeat("e", 64))
		if _, err := attempts.Record(ctx, RecordAttemptInput{EngagementID: eng.ID, TargetAsset: "192.0.2.5:445",
			Technique: "exploit/test/module", Catalogue: "metasploit", CatalogueVersion: "6.4.0", ATTCKTechniqueID: "T1210",
			AuthorizationID: &authID, PolicyDecision: "approved", Mode: AttemptModeExecuted, Outcome: OutcomeSucceeded,
			PredicateKind: "session_opened", Operator: "operator"}); err != nil {
			t.Fatal(err)
		}
		var plan []PlannedExploit
		got := failEachStatement(t, f.pool, fs, true, func(int) error {
			var err error
			plan, err = f.roes.ExploitPlan(ctx, eng.ID)
			return err
		})
		if len(plan) != 1 || plan[0].Used != 1 {
			t.Errorf("plan = %+v, want the module used once", plan)
		}
		for _, k := range []string{stmtRow, stmtQuery, stmtQuery + " read"} {
			if got[k] == 0 {
				t.Errorf("failed %v, want a %s among them", got, k)
			}
		}
	})
}

func TestRoeSignSignedFaults(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newSignoffFixture(t, "roe-signed-faults")
	roeCatalogue(t, f.pool)
	f.enrol(t, "bob", 2)
	auth := f.scopedAuthorization(t, "roe-signed-faults", &sandbox.TargetScope{Hostnames: []string{".example.com"}})
	if _, _, err := f.engs.SetAuthorization(ctx, f.eng.ID, auth.ID, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := f.roes.SaveDraft(ctx, f.eng.ID, json.RawMessage(roeStrictDoc), "", "agent"); err != nil {
		t.Fatal(err)
	}
	env := mustSign(t, f.priv, f.prepare(t).Statement)
	fs := withFaults(f.pool)

	got := failEachStatement(t, f.pool, fs, true, func(int) error {
		_, err := f.roes.Sign(ctx, SignRoEInput{EngagementID: f.eng.ID, Envelope: &env, RequireSignature: true,
			RequireAuthorization: true, Audit: roeAudit})
		return err
	})
	for _, k := range []string{stmtBegin, stmtRow, stmtExec, stmtCommit} {
		if got[k] == 0 {
			t.Errorf("failed %v, want a %s among them", got, k)
		}
	}
	if cur, err := f.roes.Current(ctx, f.eng.ID); err != nil || cur.Assurance != AssuranceSigned {
		t.Errorf("Current = %+v, %v; want signed", cur, err)
	}
}

func TestRoeSignRefusesUnreadableDraft(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRoEFixture(t)
	eng := f.start(t, "roe-unreadable", EngagementPlanned)
	d, err := f.roes.SaveDraft(ctx, eng.ID, json.RawMessage(signableRoE), "", "agent")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(ctx, `UPDATE harness.roe_documents SET document = '{"scopes":1}' WHERE id = $1`, d.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.roes.Sign(ctx, SignRoEInput{EngagementID: eng.ID, SignedBy: "op", Attestation: "ok"}); err == nil {
		t.Error("signed a draft whose stored document cannot be read")
	}
}
