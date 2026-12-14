package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"tester-harness/internal/roe"
	"tester-harness/internal/sandbox"
)

func (f roeFixture) scopedAuthorization(t *testing.T, name string, scope *sandbox.TargetScope) Authorization {
	t.Helper()
	a, _, err := f.auths.Create(context.Background(), CreateAuthorizationInput{Title: name, ClientName: "Example Corp",
		Document: []byte(name), AttestedBy: "op", Scope: scope})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func (f roeFixture) unscoped(t *testing.T, name, status string) Engagement {
	t.Helper()
	e, err := f.engs.Start(context.Background(), Engagement{Name: name, Target: name + ".example.com", Status: status})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestSetAuthorizationChecksScope(t *testing.T) {
	t.Parallel()
	f := newRoEFixture(t)
	ctx := context.Background()
	wide := f.scopedAuthorization(t, "wide", &sandbox.TargetScope{Hostnames: []string{".example.com"}})
	narrow := f.scopedAuthorization(t, "narrow", &sandbox.TargetScope{Hostnames: []string{"other.test"}})

	running := f.start(t, "fit-run", EngagementInProgress)
	if _, _, err := f.engs.SetAuthorization(ctx, running.ID, narrow.ID, nil); !errors.Is(err, ErrOutsideAuthorization) || !strings.Contains(err.Error(), "agent.example.com") {
		t.Errorf("attach an authorization the scope reaches outside = %v", err)
	}
	if got, _ := f.engs.Get(ctx, running.ID); got.AuthorizationID != nil {
		t.Errorf("a refused attach changed the authorization to %v", *got.AuthorizationID)
	}
	if out, prev, err := f.engs.SetAuthorization(ctx, running.ID, wide.ID, nil); err != nil || prev != nil || *out.AuthorizationID != wide.ID {
		t.Errorf("attach a covering authorization = %v, %v", prev, err)
	}

	if _, _, err := f.engs.SetAuthorization(ctx, f.unscoped(t, "fit-plan", EngagementPlanned).ID, narrow.ID, nil); err != nil {
		t.Errorf("attach to a planned engagement that names no targets yet = %v", err)
	}
	if _, _, err := f.engs.SetAuthorization(ctx, f.unscoped(t, "fit-open", EngagementInProgress).ID, narrow.ID, nil); !errors.Is(err, ErrOutsideAuthorization) {
		t.Errorf("attach to a running engagement with no scope = %v", err)
	}
	bad := f.start(t, "fit-bad", EngagementInProgress)
	if _, err := f.pool.Exec(ctx, `UPDATE harness.engagements SET scope = '{"cidrs":"x"}' WHERE id = $1`, bad.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.engs.SetAuthorization(ctx, bad.ID, wide.ID, nil); err == nil || !strings.Contains(err.Error(), "unreadable") {
		t.Errorf("attach with an unreadable scope = %v", err)
	}
}

func TestRoESignWithinAuthorization(t *testing.T) {
	t.Parallel()
	f := newRoEFixture(t)
	ctx := context.Background()
	eng := f.unscoped(t, "fit-sign", EngagementPlanned)
	draftScope := sandbox.Scope{Hostnames: []string{"app.example.com"}}

	if fit, err := f.roes.FitAuthorization(ctx, eng.ID, draftScope); err != nil || fit.AuthorizationID != nil || fit.MachineChecked || fit.Within != nil {
		t.Errorf("fit with no authorization = %+v, %v", fit, err)
	}
	plain := f.scopedAuthorization(t, "plain", nil)
	if _, _, err := f.engs.SetAuthorization(ctx, eng.ID, plain.ID, nil); err != nil {
		t.Fatal(err)
	}
	if fit, err := f.roes.FitAuthorization(ctx, eng.ID, draftScope); err != nil || *fit.AuthorizationID != plain.ID || fit.MachineChecked || fit.Within != nil {
		t.Errorf("fit with an unscoped authorization = %+v, %v", fit, err)
	}

	narrow := f.scopedAuthorization(t, "narrow", &sandbox.TargetScope{Hostnames: []string{"other.test"}})
	if _, _, err := f.engs.SetAuthorization(ctx, eng.ID, narrow.ID, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := f.roes.SaveDraft(ctx, eng.ID, json.RawMessage(signableRoE), "", "agent"); err != nil {
		t.Fatal(err)
	}
	fit, err := f.roes.FitAuthorization(ctx, eng.ID, draftScope)
	if err != nil || !fit.MachineChecked || fit.Within == nil || *fit.Within || !strings.Contains(fit.Outside, "app.example.com") {
		t.Errorf("fit outside = %+v, %v", fit, err)
	}
	sign := SignRoEInput{EngagementID: eng.ID, SignedBy: "op", Attestation: "ok"}
	if _, err := f.roes.Sign(ctx, sign); !errors.Is(err, roe.ErrInvalid) || !errors.Is(err, ErrOutsideAuthorization) || !strings.Contains(err.Error(), "app.example.com") {
		t.Errorf("sign an RoE outside its authorization = %v", err)
	}

	wide := f.scopedAuthorization(t, "wide", &sandbox.TargetScope{Hostnames: []string{".example.com"}})
	if _, _, err := f.engs.SetAuthorization(ctx, eng.ID, wide.ID, nil); err != nil {
		t.Fatal(err)
	}
	if fit, err := f.roes.FitAuthorization(ctx, eng.ID, draftScope); err != nil || fit.Within == nil || !*fit.Within || fit.Outside != "" {
		t.Errorf("fit inside = %+v, %v", fit, err)
	}
	if _, err := f.roes.Sign(ctx, sign); err != nil {
		t.Fatalf("sign an RoE inside its authorization: %v", err)
	}
	// Signed, the engagement now has a scope, which a narrower authorization cannot take.
	if _, _, err := f.engs.SetAuthorization(ctx, eng.ID, narrow.ID, nil); !errors.Is(err, ErrOutsideAuthorization) {
		t.Errorf("swap in a narrower authorization after signing = %v", err)
	}

	if _, err := f.roes.FitAuthorization(ctx, 1<<40, draftScope); !errors.Is(err, ErrNotFound) {
		t.Errorf("fit for an unknown engagement = %v", err)
	}
	var none *RoEs
	if _, err := none.FitAuthorization(ctx, eng.ID, draftScope); err == nil {
		t.Error("nil store fit")
	}
}

func TestEngagementBindsItsAuthorization(t *testing.T) {
	t.Parallel()
	f := newRoEFixture(t)
	ctx := context.Background()
	until := authUntil
	a, _, err := f.auths.Create(ctx, CreateAuthorizationInput{Title: "bound", ClientName: "Example Corp", Document: []byte("bound"),
		AttestedBy: "op", ValidUntil: &until, Scope: &sandbox.TargetScope{Hostnames: []string{".example.com"}}})
	if err != nil {
		t.Fatal(err)
	}
	eng := f.start(t, "bind-auth", EngagementInProgress)
	if st := eng.BindState(); st.Authorization.ID != 0 {
		t.Errorf("an engagement without an authorization binds %+v", st.Authorization)
	}
	if _, _, err := f.engs.SetAuthorization(ctx, eng.ID, a.ID, nil); err != nil {
		t.Fatal(err)
	}
	got, err := f.engs.Get(ctx, eng.ID)
	if err != nil {
		t.Fatal(err)
	}
	ref := got.BindState().Authorization
	if ref.ID != a.ID || ref.Scope == nil || ref.Scope.Hostnames[0] != ".example.com" || ref.ValidUntil == nil || !ref.ValidUntil.Equal(until) {
		t.Errorf("bound authorization = %+v", ref)
	}

	planned := f.unscoped(t, "bind-plan", EngagementPlanned)
	if _, _, err := f.engs.SetAuthorization(ctx, planned.ID, a.ID, nil); err != nil {
		t.Fatal(err)
	}
	done := f.start(t, "bind-done", EngagementInProgress)
	if _, _, err := f.engs.SetAuthorization(ctx, done.ID, a.ID, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := f.engs.Finish(ctx, done.ID, "complete", nil); err != nil {
		t.Fatal(err)
	}
	if ids, err := f.engs.OpenUnderAuthorization(ctx, a.ID); err != nil || len(ids) != 2 || ids[0] != eng.ID || ids[1] != planned.ID {
		t.Errorf("open engagements under the authorization = %v, %v", ids, err)
	}
	var none *Engagements
	if _, err := none.OpenUnderAuthorization(ctx, a.ID); err == nil {
		t.Error("nil store OpenUnderAuthorization")
	}

	// A stored authorization scope that does not parse fails the read rather
	// than binding the engagement without its bound.
	if _, err := f.pool.Exec(ctx, `UPDATE harness.authorizations SET scope = '{"cidrs":["nope"]}' WHERE id = $1`, a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.engs.Get(ctx, eng.ID); err == nil || !strings.Contains(err.Error(), "authorization's scope") {
		t.Errorf("Get with an unreadable authorization scope = %v", err)
	}
}
