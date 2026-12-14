package postgres

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"tester-harness/internal/events"
)

// unwritable is an audit event the activity table refuses: it names an
// engagement that does not exist.
func unwritable() []events.ActivityEvent {
	return []events.ActivityEvent{{Type: events.TypeRoESigned, Source: events.SourceOperator, EngagementID: 987654321}}
}

// An act whose audit record cannot be written does not happen.
func TestRoESignRollsBackWithoutItsRecord(t *testing.T) {
	t.Parallel()
	f := newRoEFixture(t)
	ctx := context.Background()
	eng := f.start(t, "roe-audit", EngagementPlanned)
	if _, err := f.roes.SaveDraft(ctx, eng.ID, json.RawMessage(signableRoE), "", "agent"); err != nil {
		t.Fatal(err)
	}
	sign := func(audit func(SignedRoE) []events.ActivityEvent) (SignedRoE, error) {
		return f.roes.Sign(ctx, SignRoEInput{EngagementID: eng.ID, SignedBy: "op", Attestation: "reviewed", Audit: audit})
	}
	if _, err := sign(func(SignedRoE) []events.ActivityEvent { return unwritable() }); err == nil {
		t.Fatal("signed with an audit record that could not be written")
	}
	if d, err := f.roes.Draft(ctx, eng.ID); err != nil || d.Status != RoEDraft {
		t.Fatalf("after the refused sign-off the draft is %+v, %v", d, err)
	}
	if e, _ := f.engs.Get(ctx, eng.ID); e.Status != EngagementPlanned || e.CurrentRoEID != nil {
		t.Fatalf("after the refused sign-off the engagement is %+v", e)
	}

	out, err := sign(func(o SignedRoE) []events.ActivityEvent {
		return []events.ActivityEvent{{Type: events.TypeRoESigned, Source: events.SourceOperator, EngagementID: o.Engagement.ID, Title: "signed"}}
	})
	if err != nil || len(out.Audited) != 1 || !out.Audited[0].Persisted || out.Audited[0].ID == "" {
		t.Fatalf("signed = %+v, %v", out.Audited, err)
	}
	var id string
	if err := f.pool.QueryRow(ctx, `SELECT event_id FROM harness.activity_events WHERE event_type = 'roe_signed' AND engagement_id = $1`,
		eng.ID).Scan(&id); err != nil || id != out.Audited[0].ID {
		t.Errorf("the record written = %q, %v; want %q", id, err, out.Audited[0].ID)
	}
}

func TestCheckpointAnswerRollsBackWithoutItsRecord(t *testing.T) {
	t.Parallel()
	f := newSignoffFixture(t, "checkpoint-audit")
	ctx := context.Background()
	store := NewCheckpoints(f.pool)
	c, err := store.Open(ctx, OpenCheckpointInput{EngagementID: f.eng.ID, Title: "Pivot", Question: "Go deeper?", Options: []string{"yes", "no"}})
	if err != nil {
		t.Fatal(err)
	}
	fail := func(Checkpoint) []events.ActivityEvent { return unwritable() }
	if _, err := store.Answer(ctx, AnswerCheckpointInput{ID: c.ID, Choice: "no", AnsweredBy: "op", Audit: fail}); err == nil {
		t.Fatal("answered with a record that could not be written")
	}
	p, err := store.PrepareAnswer(ctx, PrepareAnswerInput{ID: c.ID, Operator: "alice", KeyID: f.keyID, Choice: "no"})
	if err != nil {
		t.Fatal(err)
	}
	env := mustSign(t, f.priv, p.Statement)
	if _, err := store.AnswerSigned(ctx, c.ID, "", "no", env, time.Time{}, fail); err == nil {
		t.Fatal("answered under a signature with a record that could not be written")
	}
	var signoffs int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM harness.signoffs`).Scan(&signoffs); err != nil || signoffs != 0 {
		t.Errorf("the refused answer left %d sign-offs, %v", signoffs, err)
	}
	if got, _ := store.Get(ctx, c.ID); got.Status != CheckpointOpen {
		t.Fatalf("after the refused answers the checkpoint is %s", got.Status)
	}

	got, err := store.AnswerSigned(ctx, c.ID, "", "no", env, time.Time{}, func(c Checkpoint) []events.ActivityEvent {
		return []events.ActivityEvent{{Type: events.TypeCheckpointAnswered, Source: events.SourceOperator, EngagementID: c.EngagementID}}
	})
	if err != nil || got.Status != CheckpointAnswered || len(got.Audited) != 1 || !got.Audited[0].Persisted {
		t.Fatalf("answered = %+v, %v", got, err)
	}
}

// failing builds an unwritable record while *fail is set, and a good one after.
func failing[T any](fail *bool, engagementID func(T) int64) func(T) []events.ActivityEvent {
	return func(v T) []events.ActivityEvent {
		if *fail {
			return unwritable()
		}
		return []events.ActivityEvent{{Type: events.TypeApprovalDecided, Source: events.SourceOperator, EngagementID: engagementID(v)}}
	}
}

func TestApprovalChangesRollBackWithoutTheirRecord(t *testing.T) {
	t.Parallel()
	store, eng := seedApprovalEngagement(t, "approval-audit-fail")
	ctx := context.Background()
	fail, published := true, 0
	build := failing(&fail, func(r ApprovalRequest) int64 { return r.EngagementID })
	store.SetAudit(func(_ string, r ApprovalRequest, _ *DeviationBudget) []events.ActivityEvent { return build(r) },
		func(events.ActivityEvent) { published++ })
	create := func() (ApprovalRequest, error) {
		return store.Create(ctx, CreateApprovalInput{EngagementID: eng.ID, ToolName: "sqlmap", Reason: "r", ExpiresAt: time.Now().Add(time.Minute)})
	}
	if _, err := create(); err == nil {
		t.Fatal("a request was made without its record")
	}
	if pending, _ := store.List(ctx, ApprovalPending, eng.ID, 10); len(pending) != 0 {
		t.Fatalf("a refused request left %d pending", len(pending))
	}
	fail = false
	req, err := create()
	if err != nil {
		t.Fatal(err)
	}
	fail = true
	if _, err := store.Decide(ctx, req.ID, true, "alice", ""); err == nil {
		t.Fatal("decided without a record")
	}
	if got, _ := store.Get(ctx, req.ID); got.Status != ApprovalPending {
		t.Fatalf("after the refused decision the request is %s", got.Status)
	}
	if published != 1 {
		t.Errorf("published %d records, want only the request's", published)
	}
}

func TestAuthorizationChangesRollBackWithoutTheirRecord(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	auths, engs := NewAuthorizations(pool), NewEngagements(pool)
	engs.SetTargets(NewTargets(pool))
	ctx := context.Background()
	eng, err := engs.Start(ctx, Engagement{Name: "auth-audit", Target: "auth-audit.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	fail := true
	build := failing(&fail, func(Authorization) int64 { return eng.ID })
	in := CreateAuthorizationInput{Title: "letter", ClientName: "Example Corp", Document: []byte("letter"), AttestedBy: "alice", Audit: build}
	if _, _, err := auths.Create(ctx, in); err == nil {
		t.Fatal("recorded an authorization without its record")
	}
	if list, _ := auths.List(ctx, 10); len(list) != 0 {
		t.Fatal("the refused authorization was stored")
	}
	fail = false
	rec, created, err := auths.Create(ctx, in)
	if err != nil || !created || len(rec.Audited) != 1 {
		t.Fatalf("created = %+v %v %v", rec, created, err)
	}

	fail = true
	if _, err := auths.RecordScope(ctx, RecordScopeInput{AuthorizationID: rec.ID, Scope: testScope, AttestedBy: "op", Audit: build}); err == nil {
		t.Fatal("recorded a scope without its record")
	}
	if got, _ := auths.Get(ctx, rec.ID); got.ScopeSHA256 != "" {
		t.Fatal("the refused scope was stored")
	}
	attach := func(*int64) []events.ActivityEvent { return build(rec) }
	if _, _, err := engs.SetAuthorization(ctx, eng.ID, rec.ID, attach); err == nil {
		t.Fatal("attached an authorization without its record")
	}
	if got, _ := engs.Get(ctx, eng.ID); got.AuthorizationID != nil {
		t.Fatal("the refused attachment was stored")
	}
	fail = false
	got, _, err := engs.SetAuthorization(ctx, eng.ID, rec.ID, attach)
	if err != nil || len(got.Audited) != 1 || got.AuthorizationID == nil {
		t.Fatalf("attached = %+v, %v", got, err)
	}
}

// refuseActivity makes every activity insert fail, as an audit write that
// cannot happen.
func refuseActivity(t *testing.T, pool *Pool, refuse bool) {
	t.Helper()
	q := `ALTER TABLE harness.activity_events DROP CONSTRAINT IF EXISTS refuse_writes`
	if refuse {
		q = `ALTER TABLE harness.activity_events ADD CONSTRAINT refuse_writes CHECK (false) NOT VALID`
	}
	if _, err := pool.Exec(context.Background(), q); err != nil {
		t.Fatal(err)
	}
}

func TestOperatorChangesRollBackWithoutTheirRecord(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	ops := NewOperators(pool)
	var published []events.ActivityEvent
	ops.SetAudit(func(ev events.ActivityEvent) { published = append(published, ev) })
	ctx := context.Background()
	pub := make([]byte, 32)
	pub[0] = 1

	refuseActivity(t, pool, true)
	if _, err := ops.Create(ctx, "alice", ""); err == nil {
		t.Fatal("created an operator without its record")
	}
	if list, _ := ops.List(ctx); len(list) != 0 {
		t.Fatalf("the refused operator was stored: %+v", list)
	}
	refuseActivity(t, pool, false)
	op, err := ops.Create(ctx, "alice", "")
	if err != nil {
		t.Fatal(err)
	}
	refuseActivity(t, pool, true)
	if _, err := ops.EnrolKey(ctx, op.ID, "ed25519", pub, "k1", "", nil); err == nil {
		t.Fatal("enrolled a key without its record")
	}
	refuseActivity(t, pool, false)
	if _, err := ops.EnrolKey(ctx, op.ID, "ed25519", pub, "k1", "laptop", nil); err != nil {
		t.Fatal(err)
	}
	refuseActivity(t, pool, true)
	if err := ops.RevokeKey(ctx, "k1", "lost", nil); err == nil {
		t.Fatal("revoked a key without its record")
	}
	if err := ops.Disable(ctx, op.ID); err == nil {
		t.Fatal("disabled an operator without its record")
	}
	if got, _ := ops.Get(ctx, op.ID); !got.Enabled() || len(got.Keys) != 1 || got.Keys[0].RevokedAt != nil {
		t.Fatalf("after the refused changes the operator is %+v", got)
	}
	refuseActivity(t, pool, false)
	if err := ops.RevokeKey(ctx, "k1", "lost", nil); err != nil {
		t.Fatal(err)
	}
	if err := ops.Disable(ctx, op.ID); err != nil {
		t.Fatal(err)
	}
	// Disabling again changes nothing and records nothing.
	if err := ops.Disable(ctx, op.ID); err != nil {
		t.Fatal(err)
	}
	var types []string
	for _, ev := range published {
		if !ev.Persisted || ev.Source != events.SourceOperator {
			t.Errorf("published %+v", ev)
		}
		types = append(types, ev.Type)
	}
	want := []string{events.TypeOperatorCreated, events.TypeOperatorKeyEnrolled, events.TypeOperatorKeyRevoked, events.TypeOperatorDisabled}
	if !slices.Equal(types, want) {
		t.Errorf("published %v, want %v", types, want)
	}
}

func TestEngagementControlRollsBackWithoutItsRecord(t *testing.T) {
	t.Parallel()
	f := newRoEFixture(t)
	ctx := context.Background()
	eng := f.start(t, "control-audit", EngagementInProgress)
	fail := func(Engagement) []events.ActivityEvent { return unwritable() }
	if _, err := f.engs.Hold(ctx, eng.ID, "pause", "alice", fail); err == nil {
		t.Fatal("held without a record")
	}
	if got, _ := f.engs.Get(ctx, eng.ID); got.HeldAt != nil {
		t.Fatal("the refused hold was stored")
	}
	ok := func(e Engagement) []events.ActivityEvent {
		return []events.ActivityEvent{{Type: events.TypeEngagementHeld, Source: events.SourceOperator, EngagementID: e.ID}}
	}
	held, err := f.engs.Hold(ctx, eng.ID, "pause", "alice", ok)
	if err != nil || len(held.Audited) != 1 || !held.Audited[0].Persisted {
		t.Fatalf("held = %+v, %v", held.Audited, err)
	}
	if _, err := f.engs.Release(ctx, eng.ID, fail); err == nil {
		t.Fatal("released without a record")
	}
	if _, _, err := f.engs.Abort(ctx, eng.ID, "done", "alice", fail); err == nil {
		t.Fatal("aborted without a record")
	}
	if got, _ := f.engs.Get(ctx, eng.ID); got.HeldAt == nil || got.Status != EngagementInProgress {
		t.Fatalf("after the refused release and abort the engagement is %+v", got)
	}
}
