package signoff

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"

	"go.uber.org/zap"

	"tester-harness/internal/assets"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/overtness"
	"tester-harness/internal/roe"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/testkit/pgtest"
	"tester-harness/internal/testkit/signofftest"
)

type fakeSessions struct {
	engagementID int64
	scope        sandbox.Scope
	planned      bool
	roe          sandbox.RoERef
	calls        int
}

func (f *fakeSessions) RebindEngagement(id int64, st sandbox.EngagementState) int {
	f.engagementID, f.scope, f.planned, f.roe = id, st.Scope, st.Planned, st.RoE
	f.calls++
	return 2
}

type bus struct {
	mu  sync.Mutex
	evs []events.ActivityEvent
}

func (b *bus) Publish(ev events.ActivityEvent) { b.mu.Lock(); b.evs = append(b.evs, ev); b.mu.Unlock() }
func (b *bus) Subscribe(events.Filter) (<-chan events.ActivityEvent, func()) {
	return make(chan events.ActivityEvent), func() {}
}
func (b *bus) Recent(events.Filter) []events.ActivityEvent { return nil }

func TestSignerSign(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "signoff", Target: "app.example.com", Status: pgdb.EngagementPlanned})
	if err != nil {
		t.Fatal(err)
	}
	roes := pgdb.NewRoEs(pool)
	sessions, b := &fakeSessions{}, &bus{}
	var recycled []int64
	s := New(roes, sessions, func(_ context.Context, id int64) { recycled = append(recycled, id) }, b, Policy{}, nil)

	if _, err := s.Sign(ctx, eng.ID, SignInput{SignedBy: "op", Attestation: "reviewed"}); !errors.Is(err, pgdb.ErrNotFound) {
		t.Fatalf("Sign with no draft = %v, want ErrNotFound", err)
	}
	if sessions.calls != 0 || len(recycled) != 0 || len(b.evs) != 0 {
		t.Fatal("a failed sign-off touched sessions, the sandbox or the audit log")
	}

	var lastRoE int64
	for v := 1; v <= 2; v++ {
		if _, err := roes.SaveDraft(ctx, eng.ID, []byte(`{"scope":{"hostnames":["app.example.com"]}}`), "", "agent"); err != nil {
			t.Fatal(err)
		}
		out, err := s.Sign(ctx, eng.ID, SignInput{SignedBy: "op", Attestation: "reviewed"})
		lastRoE = out.RoE.ID
		if err != nil {
			t.Fatalf("Sign v%d: %v", v, err)
		}
		if out.Activated != (v == 1) {
			t.Errorf("v%d activated = %v", v, out.Activated)
		}
	}
	if sessions.engagementID != eng.ID || sessions.planned || len(sessions.scope.Hostnames) != 1 ||
		sessions.roe != (sandbox.RoERef{RoEID: lastRoE}) {
		t.Errorf("sessions rebound with %+v, want RoE %d unsigned", sessions, lastRoE)
	}
	if len(recycled) != 2 || recycled[0] != eng.ID {
		t.Errorf("recycled = %v, want the engagement's sandbox rebuilt on each sign-off", recycled)
	}
	var signed, superseded, applied int
	for _, ev := range b.evs {
		if ev.EngagementID != eng.ID {
			t.Errorf("event %+v", ev)
		}
		switch ev.Type {
		case events.TypeRoESigned:
			signed++
			if ev.Payload["content_hash"] == "" || ev.Payload["assurance"] != pgdb.AssuranceAttested || !ev.Persisted ||
				ev.Payload["signoff_id"] != nil || ev.Source != events.SourceOperator || !strings.Contains(ev.Title, "attested by op (unsigned)") {
				t.Errorf("roe_signed = %+v", ev)
			}
		case events.TypeRoESuperseded:
			superseded++
		case events.TypeRoEApplied:
			applied++
			if ev.Payload["sessions"] != 2 || ev.Persisted {
				t.Errorf("roe_applied = %+v", ev)
			}
		}
	}
	if signed != 2 || superseded != 1 || applied != 2 {
		t.Errorf("events: %d signed, %d superseded, %d applied", signed, superseded, applied)
	}
	// The sign-offs were written with them, before anything was published.
	var rows int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM harness.activity_events
		WHERE engagement_id = $1 AND event_type IN ('roe_signed', 'roe_superseded')`, eng.ID).Scan(&rows); err != nil || rows != 3 {
		t.Errorf("audit rows = %d, %v; want 3", rows, err)
	}
}

func TestSignerUnavailable(t *testing.T) {
	if New(nil, &fakeSessions{}, nil, nil, Policy{}, nil) != nil || New(new(pgdb.RoEs), nil, nil, nil, Policy{}, nil) != nil {
		t.Fatal("New must be nil without a store and sessions")
	}
	var s *Signer
	if _, err := s.Sign(context.Background(), 1, SignInput{SignedBy: "op", Attestation: "x"}); !errors.Is(err, ErrUnavailable) {
		t.Errorf("nil Signer = %v, want ErrUnavailable", err)
	}
}

func TestSignerSignedEnvelope(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "signed", Target: "app.example.com", Status: pgdb.EngagementPlanned})
	if err != nil {
		t.Fatal(err)
	}
	roes := pgdb.NewRoEs(pool)
	if _, err := roes.SaveDraft(ctx, eng.ID, []byte(`{"scope":{"hostnames":["app.example.com"]}}`), "", "agent"); err != nil {
		t.Fatal(err)
	}
	_, keyID, priv := signofftest.Operator(t, pgdb.NewOperators(pool), "alice", 1)
	b, sessions := &bus{}, &fakeSessions{}
	s := New(roes, sessions, nil, b, Policy{RequireSignature: true}, nil)

	if _, err := s.Sign(ctx, eng.ID, SignInput{SignedBy: "alice", Attestation: "ok"}); !errors.Is(err, pgdb.ErrSignoffRefused) {
		t.Fatalf("attested sign-off under RequireSignature = %v, want ErrSignoffRefused", err)
	}
	p, err := roes.PrepareSignoff(ctx, pgdb.PrepareRoESignoffInput{EngagementID: eng.ID, Operator: "alice", KeyID: keyID, Attestation: "reviewed"})
	if err != nil {
		t.Fatal(err)
	}
	env := signofftest.Sign(t, priv, p.Canonical)
	out, err := s.Sign(ctx, eng.ID, SignInput{Envelope: &env})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if out.RoE.Assurance != pgdb.AssuranceSigned || out.Signoff == nil {
		t.Fatalf("signed = %+v", out)
	}
	if want := (sandbox.RoERef{RoEID: out.RoE.ID, SignoffID: out.Signoff.ID}); sessions.roe != want {
		t.Errorf("sessions rebound to RoE %+v, want %+v", sessions.roe, want)
	}
	for _, ev := range b.evs {
		if ev.Type != events.TypeRoESigned {
			continue
		}
		pl := ev.Payload
		if pl["assurance"] != pgdb.AssuranceSigned || pl["signoff_id"] != out.Signoff.ID || pl["statement_sha256"] != p.SHA256 ||
			pl["key_id"] != keyID || pl["signed_by"] != "alice" || !strings.Contains(ev.Title, "signed by alice with key") {
			t.Errorf("roe_signed = %q %v", ev.Title, pl)
		}
		return
	}
	t.Fatal("no roe_signed event")
}

func TestSignerInstallsAssetClasses(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "assets", Target: "app.example.com", Status: pgdb.EngagementPlanned})
	if err != nil {
		t.Fatal(err)
	}
	classes := pgdb.NewAssetClasses(pool)
	if _, err := classes.ReplaceForEngagement(ctx, eng.ID, []assets.Class{{Match: sandbox.Targets{Hostnames: []string{"ops.example.com"}}, Criticality: assets.Low}}); err != nil {
		t.Fatal(err)
	}
	roes, b := pgdb.NewRoEs(pool), &bus{}
	s := New(roes, &fakeSessions{}, nil, b, Policy{}, nil)
	sign := func(doc string) pgdb.SignedRoE {
		t.Helper()
		if _, err := roes.SaveDraft(ctx, eng.ID, []byte(doc), "", "agent"); err != nil {
			t.Fatal(err)
		}
		out, err := s.Sign(ctx, eng.ID, SignInput{SignedBy: "op", Attestation: "reviewed"})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	changes := func() []events.ActivityEvent {
		var out []events.ActivityEvent
		for _, ev := range b.evs {
			if ev.Type == events.TypeAssetClassesChanged {
				out = append(out, ev)
			}
		}
		return out
	}

	v1 := sign(`{"scope":{"hostnames":[".example.com"]},"assets":[{"match":{"hostnames":["db.example.com"]},"criticality":"crown_jewel","data_classes":["pci"]}]}`)
	rows, err := classes.ForEngagement(ctx, eng.ID)
	if err != nil || len(rows) != 2 || rows[0].CreatedBy != pgdb.AssetsByOperator || rows[1].CreatedBy != "roe:"+itoa(v1.RoE.ID) || rows[1].Criticality != assets.CrownJewel {
		t.Fatalf("classes after signing v1 = %+v, %v", rows, err)
	}
	if ev := changes(); len(ev) != 1 || ev[0].Payload["count"] != 1 || ev[0].Payload["by"] != "roe:"+itoa(v1.RoE.ID) {
		t.Errorf("asset_classes_changed after v1 = %+v", ev)
	}
	for _, ev := range b.evs {
		if ev.Type == events.TypeRoESigned && ev.Payload["assets"] != 1 {
			t.Errorf("roe_signed payload = %v", ev.Payload)
		}
	}

	if v2 := sign(`{"scope":{"hostnames":[".example.com"]}}`); !v2.AssetsChanged || v2.Assets != 0 {
		t.Errorf("v2 without assets = %d, changed %v", v2.Assets, v2.AssetsChanged)
	}
	if rows, _ := classes.ForEngagement(ctx, eng.ID); len(rows) != 1 || rows[0].CreatedBy != pgdb.AssetsByOperator {
		t.Errorf("the operator's class did not survive the RoE's: %+v", rows)
	}
	if v3 := sign(`{"scope":{"hostnames":[".example.com"]}}`); v3.AssetsChanged {
		t.Error("signing without assets twice reported a change")
	}
	if n := len(changes()); n != 2 {
		t.Errorf("asset_classes_changed events = %d, want 2", n)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func TestSignerRecordsOvertnessOnTheChain(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "overtness", Target: "app.example.com", Status: pgdb.EngagementPlanned})
	if err != nil {
		t.Fatal(err)
	}
	roes, b := pgdb.NewRoEs(pool), &bus{}
	s := New(roes, &fakeSessions{}, nil, b, Policy{}, nil)

	// Default is deconflicted, never silently stealth.
	if _, err := roes.SaveDraft(ctx, eng.ID, []byte(`{"scope":{"hostnames":["app.example.com"]}}`), "", "agent"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Sign(ctx, eng.ID, SignInput{SignedBy: "op", Attestation: "reviewed"}); err != nil {
		t.Fatal(err)
	}
	var sawDefault bool
	for _, ev := range b.evs {
		if ev.Type == events.TypeRoESigned && ev.Payload["overtness_mode"] == "deconflicted" {
			sawDefault = true
		}
	}
	if !sawDefault {
		t.Errorf("roe_signed did not record the default deconflicted mode: %+v", b.evs)
	}

	// A below-baseline stealth document without a covert clause cannot even be
	// saved as a draft, so it can never be signed or put in force.
	if _, err := roes.SaveDraft(ctx, eng.ID, []byte(`{"schema_version":3,"scope":{"hostnames":["app.example.com"]},"overtness":{"mode":"stealth"}}`), "", "agent"); !errors.Is(err, roe.ErrInvalid) {
		t.Fatalf("SaveDraft(stealth without covert) = %v, want ErrInvalid", err)
	}

	// With the covert clause the mode and the authorization land in the
	// hash-chained roe_signed payload.
	b.evs = nil
	doc := `{"schema_version":3,"scope":{"hostnames":["app.example.com"]},"overtness":{"mode":"stealth","covert":{"client_authorizer":"Example CISO","reference":"MSA-7","rationale":"red-team window"}}}`
	if _, err := roes.SaveDraft(ctx, eng.ID, []byte(doc), "", "agent"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Sign(ctx, eng.ID, SignInput{SignedBy: "op", Attestation: "reviewed"}); err != nil {
		t.Fatal(err)
	}
	for _, ev := range b.evs {
		if ev.Type != events.TypeRoESigned {
			continue
		}
		if ev.Payload["overtness_mode"] != "stealth" {
			t.Errorf("overtness_mode = %v, want stealth", ev.Payload["overtness_mode"])
		}
		ov, ok := ev.Payload["overtness"].(overtness.Resolved)
		if !ok || !ov.BelowBaseline || ov.Covert == nil || ov.Covert.ClientAuthorizer != "Example CISO" || ov.Covert.Reference != "MSA-7" {
			t.Errorf("overtness payload = %+v", ev.Payload["overtness"])
		}
		return
	}
	t.Fatal("no roe_signed event for stealth RoE")
}
