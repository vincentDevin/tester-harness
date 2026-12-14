package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"tester-harness/internal/intercept"
	"tester-harness/internal/roe"
	"tester-harness/internal/sandbox"
)

const signableRoE = `{"scope":{"hostnames":["app.example.com"]},"opsec":"stealth",
	"tools":[{"match_type":"argv","pattern":"[\"sqlmap\"]","action":"allow","reason":"planned"},
	         {"match_type":"tool","pattern":"hydra","action":"deny"}]}`

type roeFixture struct {
	roes  *RoEs
	engs  *Engagements
	auths *Authorizations
	rules *InterceptRules
	pool  *Pool
}

func newRoEFixture(t *testing.T) roeFixture {
	t.Helper()
	pool := newTestPool(t)
	engs := NewEngagements(pool)
	engs.SetTargets(NewTargets(pool))
	return roeFixture{roes: NewRoEs(pool), engs: engs, auths: NewAuthorizations(pool), rules: NewInterceptRules(pool), pool: pool}
}

func (f roeFixture) start(t *testing.T, name, status string) Engagement {
	t.Helper()
	e, err := f.engs.Start(context.Background(), Engagement{
		Name: name, Target: name + ".example.com", Status: status, Scope: []byte(`{"hostnames":["agent.example.com"]}`),
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	return e
}

func TestRoEDraftsAndVersions(t *testing.T) {
	t.Parallel()
	f := newRoEFixture(t)
	ctx := context.Background()
	eng := f.start(t, "roe-drafts", EngagementPlanned)
	if eng.Status != EngagementPlanned || eng.CurrentRoEID != nil {
		t.Fatalf("started = %+v, want planned with no RoE", eng)
	}

	if _, err := f.roes.Draft(ctx, eng.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("Draft before any = %v, want ErrNotFound", err)
	}
	v1, err := f.roes.SaveDraft(ctx, eng.ID, json.RawMessage(`{"scope":{"hostnames":["app.example.com"]}}`), "first pass", "agent:conn-1")
	if err != nil {
		t.Fatalf("SaveDraft: %v", err)
	}
	if v1.Version != 1 || v1.Status != RoEDraft || v1.DraftedBy != "agent:conn-1" || v1.ContentHash != "" || v1.SignedAt != nil {
		t.Errorf("v1 = %+v", v1)
	}
	if !strings.Contains(string(v1.Document), `"schema_version": 3`) && !strings.Contains(string(v1.Document), `"schema_version":3`) {
		t.Errorf("stored document lacks the schema version: %s", v1.Document)
	}

	// Saving again edits the same open draft.
	edited, err := f.roes.SaveDraft(ctx, eng.ID, json.RawMessage(signableRoE), "second pass", "operator")
	if err != nil {
		t.Fatalf("SaveDraft edit: %v", err)
	}
	if edited.ID != v1.ID || edited.Version != 1 || edited.Narrative != "second pass" || edited.DraftedBy != "operator" {
		t.Errorf("edited = %+v, want the same draft updated", edited)
	}
	if got, err := f.roes.Draft(ctx, eng.ID); err != nil || got.ID != v1.ID {
		t.Errorf("Draft = %+v, %v", got, err)
	}
	if got, err := f.roes.Versions(ctx, eng.ID); err != nil || len(got) != 1 || got[0].Narrative != "second pass" {
		t.Errorf("Versions = %+v, %v", got, err)
	}

	for name, raw := range map[string]string{
		"unknown field": `{"scopes":{}}`,
		"bad tool rule": `{"tools":[{"match_type":"regex","pattern":"(","action":"deny"}]}`,
	} {
		if _, err := f.roes.SaveDraft(ctx, eng.ID, json.RawMessage(raw), "", "agent"); !errors.Is(err, roe.ErrInvalid) {
			t.Errorf("%s: SaveDraft = %v, want roe.ErrInvalid", name, err)
		}
	}
	if _, err := f.roes.SaveDraft(ctx, eng.ID, nil, strings.Repeat("n", roe.MaxNarrative+1), "agent"); !errors.Is(err, roe.ErrInvalid) {
		t.Errorf("long narrative: %v, want roe.ErrInvalid", err)
	}
	if _, err := f.roes.SaveDraft(ctx, 999999, nil, "", "agent"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown engagement: %v, want ErrNotFound", err)
	}

	// After signing, the next save opens version 2.
	if _, err := f.roes.Sign(ctx, SignRoEInput{EngagementID: eng.ID, SignedBy: "op", Attestation: "reviewed"}); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	v2, err := f.roes.SaveDraft(ctx, eng.ID, json.RawMessage(signableRoE), "", "agent")
	if err != nil || v2.Version != 2 || v2.ID == v1.ID {
		t.Fatalf("next draft = %+v, %v; want version 2", v2, err)
	}
	versions, err := f.roes.Versions(ctx, eng.ID)
	if err != nil || len(versions) != 2 || versions[0].Version != 2 || versions[1].Status != RoESigned {
		t.Errorf("Versions = %+v, %v", versions, err)
	}

	if _, err := f.engs.Finish(ctx, eng.ID, "aborted", nil); err != nil {
		t.Fatalf("Finish: %v", err)
	}
	if _, err := f.roes.SaveDraft(ctx, eng.ID, nil, "", "agent"); !errors.Is(err, ErrEngagementFinished) {
		t.Errorf("draft on a finished engagement = %v, want ErrEngagementFinished", err)
	}
}

func TestRoESignActivatesAndApplies(t *testing.T) {
	t.Parallel()
	f := newRoEFixture(t)
	ctx := context.Background()
	eng := f.start(t, "roe-sign", EngagementPlanned)
	draft, err := f.roes.SaveDraft(ctx, eng.ID, json.RawMessage(signableRoE), "Only the app host.", "agent")
	if err != nil {
		t.Fatalf("SaveDraft: %v", err)
	}
	at := time.Now().Truncate(time.Microsecond)
	out, err := f.roes.Sign(ctx, SignRoEInput{EngagementID: eng.ID, SignedBy: " op ", Attestation: " reviewed with the client ", At: at})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	want, _ := roe.ContentHash(eng.ID, 1, draft.Document, draft.Narrative)
	r := out.RoE
	if r.ID != draft.ID || r.Status != RoESigned || r.ContentHash != want || r.SignedBy != "op" ||
		r.Attestation != "reviewed with the client" || r.SignedAt == nil || !r.SignedAt.Equal(at) {
		t.Errorf("signed = %+v (want hash %s)", r, want)
	}
	if !out.Activated || out.Superseded != nil || out.Rules != 2 {
		t.Errorf("outcome = activated %v, superseded %v, rules %d", out.Activated, out.Superseded, out.Rules)
	}
	e := out.Engagement
	if e.Status != EngagementInProgress || e.Opsec != "stealth" || e.CurrentRoEID == nil || *e.CurrentRoEID != r.ID ||
		!strings.Contains(string(e.Scope), "app.example.com") || strings.Contains(string(e.Scope), "agent.example.com") {
		t.Errorf("engagement after sign = %+v (scope %s)", e, e.Scope)
	}
	if cur, err := f.roes.Current(ctx, eng.ID); err != nil || cur.ID != r.ID {
		t.Errorf("Current = %+v, %v", cur, err)
	}
	if _, err := f.roes.Draft(ctx, eng.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("a signed draft is still open: %v", err)
	}

	active, err := f.rules.Active(ctx, eng.ID)
	if err != nil {
		t.Fatal(err)
	}
	var installed []intercept.Rule
	for _, rule := range active {
		if rule.CreatedBy == roe.CreatedBy(r.ID) {
			installed = append(installed, rule)
		}
	}
	if len(installed) != 2 || installed[0].Priority != roe.RulePriority || installed[0].EngagementID == nil || *installed[0].EngagementID != eng.ID {
		t.Fatalf("installed rules = %+v", installed)
	}
	if active[0].Priority > roe.RulePriority && active[0].Action != intercept.Deny {
		t.Errorf("rules out of order: %+v", active[0])
	}

	// The DB refuses to un-sign or strip the hash of a signed version.
	if _, err := f.pool.Exec(ctx, `UPDATE harness.roe_documents SET content_hash = '' WHERE id = $1`, r.ID); err == nil {
		t.Error("a signed RoE lost its content hash")
	}
}

func TestRoEResignSupersedesAndReplacesRules(t *testing.T) {
	t.Parallel()
	f := newRoEFixture(t)
	ctx := context.Background()
	eng := f.start(t, "roe-resign", EngagementInProgress)
	if _, err := f.roes.SaveDraft(ctx, eng.ID, json.RawMessage(signableRoE), "", "agent"); err != nil {
		t.Fatal(err)
	}
	first, err := f.roes.Sign(ctx, SignRoEInput{EngagementID: eng.ID, SignedBy: "op", Attestation: "v1"})
	if err != nil {
		t.Fatalf("Sign v1: %v", err)
	}
	if first.Activated {
		t.Error("signing for an in-progress engagement reported an activation")
	}
	// An operator rule for the same engagement survives re-signing.
	if _, err := f.rules.Create(ctx, intercept.Rule{Name: "operator", Enabled: true, Priority: 100, EngagementID: &eng.ID,
		MatchType: intercept.MatchTool, Pattern: "nikto", Action: intercept.Ask}); err != nil {
		t.Fatal(err)
	}

	if _, err := f.roes.SaveDraft(ctx, eng.ID, json.RawMessage(`{"scope":{"hostnames":["api.example.com"]},
		"tools":[{"match_type":"tool","pattern":"ffuf","action":"allow"}]}`), "", "operator"); err != nil {
		t.Fatal(err)
	}
	second, err := f.roes.Sign(ctx, SignRoEInput{EngagementID: eng.ID, SignedBy: "op", Attestation: "v2"})
	if err != nil {
		t.Fatalf("Sign v2: %v", err)
	}
	if second.Superseded == nil || second.Superseded.ID != first.RoE.ID || second.Superseded.Status != RoESuperseded || second.RoE.Version != 2 {
		t.Errorf("superseded = %+v, signed = %+v", second.Superseded, second.RoE)
	}
	if second.Engagement.Opsec != "stealth" {
		t.Errorf("an RoE with no opsec changed the posture to %q", second.Engagement.Opsec)
	}
	rules, err := f.rules.Active(ctx, eng.ID)
	if err != nil {
		t.Fatal(err)
	}
	var roeRules, operator int
	for _, r := range rules {
		switch {
		case r.CreatedBy == roe.CreatedBy(first.RoE.ID):
			t.Errorf("rule %q from the superseded RoE is still installed", r.Name)
		case r.CreatedBy == roe.CreatedBy(second.RoE.ID):
			roeRules++
		case r.Name == "operator":
			operator++
		}
	}
	if roeRules != 1 || operator != 1 {
		t.Errorf("rules after re-sign: %d from v2, %d operator", roeRules, operator)
	}
	if versions, err := f.roes.Versions(ctx, eng.ID); err != nil || len(versions) != 2 || versions[1].ID != first.RoE.ID ||
		versions[1].Status != RoESuperseded || versions[1].ContentHash != first.RoE.ContentHash {
		t.Errorf("a superseded RoE lost its hash: %+v, %v", versions, err)
	}
}

func TestRoESignRefusals(t *testing.T) {
	t.Parallel()
	f := newRoEFixture(t)
	ctx := context.Background()
	eng := f.start(t, "roe-refuse", EngagementPlanned)
	sign := func(in SignRoEInput) error {
		in.EngagementID = eng.ID
		_, err := f.roes.Sign(ctx, in)
		return err
	}
	ok := SignRoEInput{SignedBy: "op", Attestation: "reviewed"}

	if err := sign(ok); !errors.Is(err, ErrNotFound) {
		t.Errorf("no draft: %v, want ErrNotFound", err)
	}
	if _, err := f.roes.SaveDraft(ctx, eng.ID, json.RawMessage(`{"scope":{}}`), "", "agent"); err != nil {
		t.Fatal(err)
	}
	if err := sign(ok); !errors.Is(err, roe.ErrInvalid) || !strings.Contains(err.Error(), "names no targets") {
		t.Errorf("empty scope: %v", err)
	}
	if _, err := f.roes.SaveDraft(ctx, eng.ID, json.RawMessage(signableRoE), "", "agent"); err != nil {
		t.Fatal(err)
	}
	for _, in := range []SignRoEInput{{Attestation: "x"}, {SignedBy: "op"}, {SignedBy: " ", Attestation: " "}} {
		if err := sign(in); !errors.Is(err, roe.ErrInvalid) {
			t.Errorf("sign %+v = %v, want roe.ErrInvalid", in, err)
		}
	}

	// REQUIRE_AUTHORIZATION: none attached, then one not yet in force, then one in force.
	req := ok
	req.RequireAuthorization = true
	if err := sign(req); !errors.Is(err, roe.ErrInvalid) || !strings.Contains(err.Error(), "attach the signed client authorization") {
		t.Errorf("no authorization: %v", err)
	}
	future := time.Now().Add(48 * time.Hour)
	later, _, err := f.auths.Create(ctx, CreateAuthorizationInput{Title: "later", ClientName: "Example Corp", Document: []byte("later"),
		ValidFrom: &future, AttestedBy: "op", Attestation: "signed copy"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.engs.SetAuthorization(ctx, eng.ID, later.ID, nil); err != nil {
		t.Fatalf("attach to a planned engagement: %v", err)
	}
	if err := sign(req); !errors.Is(err, roe.ErrInvalid) || !strings.Contains(err.Error(), "does not begin until") {
		t.Errorf("authorization not yet in force: %v", err)
	}
	now, _, err := f.auths.Create(ctx, CreateAuthorizationInput{Title: "now", ClientName: "Example Corp", Document: []byte("now"),
		AttestedBy: "op", Attestation: "signed copy"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.engs.SetAuthorization(ctx, eng.ID, now.ID, nil); err != nil {
		t.Fatal(err)
	}
	if err := sign(req); !errors.Is(err, roe.ErrInvalid) || !strings.Contains(err.Error(), "no machine-checked scope") {
		t.Errorf("authorization without a scope under REQUIRE_AUTHORIZATION: %v", err)
	}
	if _, err := f.auths.RecordScope(ctx, RecordScopeInput{AuthorizationID: now.ID,
		Scope: sandbox.TargetScope{Hostnames: []string{".example.com"}}, AttestedBy: "op"}); err != nil {
		t.Fatal(err)
	}
	if err := sign(req); err != nil {
		t.Fatalf("authorized sign: %v", err)
	}

	if _, err := f.engs.Finish(ctx, eng.ID, "complete", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := f.roes.Sign(ctx, SignRoEInput{EngagementID: eng.ID, SignedBy: "op", Attestation: "x"}); !errors.Is(err, ErrEngagementFinished) {
		t.Errorf("sign after finish = %v, want ErrEngagementFinished", err)
	}
	if _, err := f.roes.Sign(ctx, SignRoEInput{EngagementID: 999999, SignedBy: "op", Attestation: "x"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown engagement = %v, want ErrNotFound", err)
	}
}

func TestRoEPlannedEngagementLifecycle(t *testing.T) {
	t.Parallel()
	f := newRoEFixture(t)
	ctx := context.Background()
	planned := f.start(t, "roe-planned", EngagementPlanned)
	if _, err := f.engs.Finish(ctx, planned.ID, "aborted", nil); err != nil {
		t.Errorf("abandoning a planned engagement: %v", err)
	}
	if _, err := f.engs.Finish(ctx, planned.ID, EngagementPlanned, nil); err == nil {
		t.Error("an engagement was finished as planned")
	}
	if e := f.start(t, "roe-default", ""); e.Status != EngagementInProgress {
		t.Errorf("default status = %q, want in_progress", e.Status)
	}
	if e := f.start(t, "roe-bogus", "complete"); e.Status != EngagementInProgress {
		t.Errorf("Start honoured status %q; only planned may be requested", e.Status)
	}
}

func TestRoEsNilStore(t *testing.T) {
	t.Parallel()
	var s *RoEs
	if NewRoEs(nil) != nil {
		t.Fatal("NewRoEs(nil) must be nil")
	}
	ctx := context.Background()
	if _, err := s.SaveDraft(ctx, 1, nil, "", ""); err == nil {
		t.Error("SaveDraft on nil store")
	}
	if _, err := s.Draft(ctx, 1); err == nil {
		t.Error("Draft on nil store")
	}
	if _, err := s.Versions(ctx, 1); err == nil {
		t.Error("Versions on nil store")
	}
	if _, err := s.Sign(ctx, SignRoEInput{EngagementID: 1, SignedBy: "op", Attestation: "x"}); err == nil {
		t.Error("Sign on nil store")
	}
}
