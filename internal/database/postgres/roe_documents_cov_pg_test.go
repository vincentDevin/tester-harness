package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"tester-harness/internal/roe"
)

func TestRoEsClosedPool(t *testing.T) {
	t.Parallel()
	s := NewRoEs(covbClosedPool(t))
	ctx := context.Background()
	if _, err := s.SaveDraft(ctx, 1, json.RawMessage(signableRoE), "", ""); err == nil || !strings.Contains(err.Error(), "begin RoE draft") {
		t.Errorf("SaveDraft = %v", err)
	}
	if _, err := s.Draft(ctx, 1); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("Draft = %v", err)
	}
	if _, err := s.Current(ctx, 1); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("Current = %v", err)
	}
	if _, err := s.Versions(ctx, 1); err == nil || !strings.Contains(err.Error(), "list RoE versions") {
		t.Errorf("Versions = %v", err)
	}
	if _, err := s.Sign(ctx, SignRoEInput{EngagementID: 1, SignedBy: "op", Attestation: "x"}); err == nil || !strings.Contains(err.Error(), "begin RoE sign-off") {
		t.Errorf("Sign = %v", err)
	}
}

func TestRoESaveDraftRefusals(t *testing.T) {
	t.Parallel()
	f := newRoEFixture(t)
	ctx := context.Background()
	eng := f.start(t, "roe-save", EngagementPlanned)

	if _, err := f.roes.SaveDraft(ctx, eng.ID, json.RawMessage(`{`), "", ""); !errors.Is(err, roe.ErrInvalid) {
		t.Errorf("malformed document = %v", err)
	}
	long := strings.Repeat("n", roe.MaxNarrative+1)
	if _, err := f.roes.SaveDraft(ctx, eng.ID, json.RawMessage(signableRoE), long, ""); !errors.Is(err, roe.ErrInvalid) {
		t.Errorf("long narrative = %v", err)
	}
	if _, err := f.roes.SaveDraft(ctx, 424242, json.RawMessage(signableRoE), "", ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown engagement = %v", err)
	}
	if _, err := f.roes.Current(ctx, eng.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("Current without signed RoE = %v", err)
	}
	if got, err := f.roes.Versions(ctx, eng.ID); err != nil || len(got) != 0 {
		t.Errorf("Versions empty = %v %v", got, err)
	}
	if _, err := f.engs.Finish(ctx, eng.ID, "aborted", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := f.roes.SaveDraft(ctx, eng.ID, json.RawMessage(signableRoE), "", ""); !errors.Is(err, ErrEngagementFinished) {
		t.Errorf("finished engagement = %v", err)
	}
}

// Each case forces one write inside the transaction to fail and expects the
// operation to surface it and leave the engagement untouched.
func TestRoESignWriteFailures(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		trigger string
		want    string
		resign  bool
	}{
		{"supersede", `BEFORE UPDATE ON harness.roe_documents FOR EACH ROW WHEN (NEW.status = 'superseded')`, "supersede RoE", true},
		{"sign", `BEFORE UPDATE ON harness.roe_documents FOR EACH ROW WHEN (NEW.status = 'signed')`, "sign RoE", false},
		{"apply", `BEFORE UPDATE ON harness.engagements FOR EACH ROW`, "apply RoE to engagement", false},
		{"remove rules", `BEFORE DELETE ON harness.intercept_rules FOR EACH STATEMENT`, "remove earlier RoE rules", false},
		{"install rule", `BEFORE INSERT ON harness.intercept_rules FOR EACH ROW`, "install RoE rule", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newRoEFixture(t)
			ctx := context.Background()
			eng := f.start(t, "roe-fail", EngagementPlanned)
			if _, err := f.roes.SaveDraft(ctx, eng.ID, json.RawMessage(signableRoE), "", "agent"); err != nil {
				t.Fatal(err)
			}
			if tc.resign {
				if _, err := f.roes.Sign(ctx, SignRoEInput{EngagementID: eng.ID, SignedBy: "op", Attestation: "ok"}); err != nil {
					t.Fatal(err)
				}
				if _, err := f.roes.SaveDraft(ctx, eng.ID, json.RawMessage(signableRoE), "v2", "agent"); err != nil {
					t.Fatal(err)
				}
			}
			covbFailOn(t, f.pool, tc.trigger)
			_, err := f.roes.Sign(ctx, SignRoEInput{EngagementID: eng.ID, SignedBy: "op", Attestation: "ok"})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Sign = %v, want %q", err, tc.want)
			}
			after, _ := f.engs.Get(ctx, eng.ID)
			if tc.resign {
				if after.CurrentRoEID == nil {
					t.Error("first signed RoE was lost")
				}
			} else if after.CurrentRoEID != nil || after.Status != EngagementPlanned {
				t.Errorf("failed sign left the engagement changed: %+v", after)
			}
		})
	}
}

func TestRoESaveDraftWriteFailure(t *testing.T) {
	t.Parallel()
	f := newRoEFixture(t)
	ctx := context.Background()
	eng := f.start(t, "roe-savefail", EngagementPlanned)
	covbFailOn(t, f.pool, `BEFORE INSERT ON harness.roe_documents FOR EACH ROW`)
	if _, err := f.roes.SaveDraft(ctx, eng.ID, json.RawMessage(signableRoE), "", ""); err == nil || !strings.Contains(err.Error(), "save RoE draft") {
		t.Errorf("SaveDraft = %v", err)
	}
}

func TestRoESignAuthorizationLoadFailure(t *testing.T) {
	t.Parallel()
	f := newRoEFixture(t)
	ctx := context.Background()
	eng := f.start(t, "roe-authfail", EngagementPlanned)
	a, _, err := f.auths.Create(ctx, CreateAuthorizationInput{Title: "t", ClientName: "c", Document: []byte("d"), AttestedBy: "op"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.engs.SetAuthorization(ctx, eng.ID, a.ID, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := f.roes.SaveDraft(ctx, eng.ID, json.RawMessage(signableRoE), "", ""); err != nil {
		t.Fatal(err)
	}
	// A column the loader scans is gone, so the authorization cannot be read.
	if _, err := f.pool.Exec(ctx, `ALTER TABLE harness.authorizations DROP COLUMN scope_summary CASCADE`); err != nil {
		t.Fatal(err)
	}
	_, err = f.roes.Sign(ctx, SignRoEInput{EngagementID: eng.ID, SignedBy: "op", Attestation: "ok", RequireAuthorization: true})
	if err == nil || !strings.Contains(err.Error(), "get authorization") {
		t.Errorf("Sign = %v", err)
	}
}
