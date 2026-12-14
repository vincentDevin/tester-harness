package control

import (
	"context"
	"errors"
	"sync"
	"testing"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/testkit/pgtest"
)

type fakeSessions struct {
	rebound []sandbox.EngagementState
	unbound []int64
}

func (f *fakeSessions) RebindEngagement(_ int64, st sandbox.EngagementState) int {
	f.rebound = append(f.rebound, st)
	return 2
}
func (f *fakeSessions) UnbindEngagement(id int64) int { f.unbound = append(f.unbound, id); return 2 }

type recBus struct {
	mu  sync.Mutex
	evs []events.ActivityEvent
}

func (b *recBus) Publish(ev events.ActivityEvent) {
	b.mu.Lock()
	b.evs = append(b.evs, ev)
	b.mu.Unlock()
}
func (b *recBus) Subscribe(events.Filter) (<-chan events.ActivityEvent, func()) {
	return make(chan events.ActivityEvent), func() {}
}
func (b *recBus) Recent(events.Filter) []events.ActivityEvent { return nil }

func TestControllerHoldReleaseAbort(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "brake", Target: "app.example.com", Scope: []byte(`{"hostnames":["app.example.com"]}`)})
	if err != nil {
		t.Fatal(err)
	}
	sessions, bus := &fakeSessions{}, &recBus{}
	var recycled, released []int64
	c := New(engs, sessions, func(_ context.Context, id int64) { recycled = append(recycled, id) },
		func(_ context.Context, id int64) { released = append(released, id) }, bus, nil)
	var stops []int64
	c.OnStop(func(id int64) { stops = append(stops, id) })

	if _, err := c.Hold(ctx, eng.ID, "client asked to pause", "", false); err != nil {
		t.Fatal(err)
	}
	if st := sessions.rebound[0]; !st.Held || st.HoldReason != "client asked to pause" || len(st.Scope.Hostnames) != 1 || len(recycled) != 0 {
		t.Errorf("soft hold rebound %+v, recycled %v", st, recycled)
	}
	if _, err := c.Hold(ctx, eng.ID, "again", "bob", true); !errors.Is(err, pgdb.ErrEngagementHeld) {
		t.Errorf("second hold = %v", err)
	}
	if _, err := c.Release(ctx, eng.ID, "alice"); err != nil {
		t.Fatal(err)
	}
	if st := sessions.rebound[1]; st.Held {
		t.Errorf("release rebound %+v", st)
	}
	if _, err := c.Hold(ctx, eng.ID, "stop now", "alice", true); err != nil {
		t.Fatal(err)
	}
	if len(recycled) != 1 || recycled[0] != eng.ID {
		t.Errorf("hold with stop_running recycled %v", recycled)
	}
	if _, err := c.Abort(ctx, eng.ID, "scope breach", "alice"); err != nil {
		t.Fatal(err)
	}
	if len(sessions.unbound) != 1 || len(released) != 1 {
		t.Errorf("abort unbound %v, released %v", sessions.unbound, released)
	}
	if len(stops) != 2 {
		t.Errorf("stops measured = %v, want the stop_running hold and the abort (not the soft hold)", stops)
	}
	if _, err := c.Release(ctx, eng.ID, "alice"); !errors.Is(err, pgdb.ErrEngagementFinished) {
		t.Errorf("release an aborted engagement = %v", err)
	}
	if _, err := c.Abort(ctx, eng.ID, "again", "alice"); !errors.Is(err, pgdb.ErrEngagementFinished) {
		t.Errorf("abort an aborted engagement = %v", err)
	}
	if len(sessions.unbound) != 1 || len(released) != 1 || len(stops) != 2 {
		t.Errorf("a refused act reached the sessions: unbound %v, released %v, stops %v", sessions.unbound, released, stops)
	}

	want := []string{events.TypeEngagementHeld, events.TypeEngagementReleased, events.TypeEngagementHeld, events.TypeEngagementFinished}
	if len(bus.evs) != len(want) {
		t.Fatalf("events = %d, want %d", len(bus.evs), len(want))
	}
	for i, ev := range bus.evs {
		if ev.Type != want[i] || ev.Source != events.SourceOperator || ev.EngagementID != eng.ID {
			t.Errorf("event %d = %+v", i, ev)
		}
	}
	if pl := bus.evs[0].Payload; pl["held_by"] != "operator" || pl[events.PayloadReason] != "client asked to pause" || pl["stop_running"] != false {
		t.Errorf("held payload = %v (an unnamed hold is by the operator)", pl)
	}
	if pl := bus.evs[3].Payload; pl[events.PayloadStatus] != pgdb.EngagementAborted || pl["aborted_by"] != "alice" || pl["finished_at"] == nil {
		t.Errorf("abort payload = %v", pl)
	}
}

// TestControllerAbortPublishesOutcome pins the symmetry with finish_engagement:
// an operator abort that writes the ledger also announces the outcome, so the
// learning loop picks aborted engagements up too.
func TestControllerAbortPublishesOutcome(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	engs.SetOutcomes(pgdb.NewEngagementOutcomes(pool))
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "abort-outcome", Target: "app.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	bus := &recBus{}
	c := New(engs, &fakeSessions{}, nil, nil, bus, nil)
	if _, err := c.Abort(ctx, eng.ID, "stop", "alice"); err != nil {
		t.Fatal(err)
	}

	if len(bus.evs) != 2 {
		t.Fatalf("events = %d, want the finished record and the outcome", len(bus.evs))
	}
	if bus.evs[0].Type != events.TypeEngagementFinished || bus.evs[1].Type != events.TypeEngagementOutcome {
		t.Errorf("events = %v, want finished then outcome", bus.evs)
	}
	if ev := bus.evs[1]; ev.Source != events.SourceOperator || ev.EngagementID != eng.ID || ev.Status != events.StatusCompleted {
		t.Errorf("outcome event = %+v", ev)
	}
	if pl := bus.evs[1].Payload; pl["computed_at"] == nil || pl["tool_calls"] == nil {
		t.Errorf("outcome payload = %v, want computed_at and tool_calls", bus.evs[1].Payload)
	}
}

func TestControllerUnavailable(t *testing.T) {
	if New(nil, &fakeSessions{}, nil, nil, nil, nil) != nil || New(new(pgdb.Engagements), nil, nil, nil, nil, nil) != nil {
		t.Fatal("New must be nil without a store and sessions")
	}
	var c *Controller
	c.OnStop(func(int64) {})
	ctx := context.Background()
	for _, err := range []error{
		func() error { _, err := c.Hold(ctx, 1, "", "", false); return err }(),
		func() error { _, err := c.Release(ctx, 1, ""); return err }(),
		func() error { _, err := c.Abort(ctx, 1, "", ""); return err }(),
	} {
		if !errors.Is(err, ErrUnavailable) {
			t.Errorf("nil Controller = %v", err)
		}
	}
}

func TestControllerRefreshesUnderAuthorization(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	auths := pgdb.NewAuthorizations(pool)
	a, _, err := auths.Create(ctx, pgdb.CreateAuthorizationInput{Title: "msa", ClientName: "c", Document: []byte("msa"), AttestedBy: "op"})
	if err != nil {
		t.Fatal(err)
	}
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "refresh", Target: "app.example.com", Scope: []byte(`{"hostnames":["app.example.com"]}`)})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := engs.SetAuthorization(ctx, eng.ID, a.ID, nil); err != nil {
		t.Fatal(err)
	}
	sessions := &fakeSessions{}
	c := New(engs, sessions, nil, nil, nil, nil)
	if _, err := auths.RecordScope(ctx, pgdb.RecordScopeInput{AuthorizationID: a.ID,
		Scope: sandbox.TargetScope{Hostnames: []string{".example.com"}}, AttestedBy: "op"}); err != nil {
		t.Fatal(err)
	}
	if n, err := c.RefreshAuthorization(ctx, a.ID); err != nil || n != 2 || len(sessions.rebound) != 1 {
		t.Fatalf("RefreshAuthorization = %d, %v (rebound %d)", n, err, len(sessions.rebound))
	}
	if st := sessions.rebound[0]; st.Authorization.ID != a.ID || st.Authorization.Scope == nil || len(st.Scope.Hostnames) != 1 {
		t.Errorf("rebound state = %+v", st)
	}
	if _, err := c.Hold(ctx, eng.ID, "no bus to tell", "", false); err != nil {
		t.Fatalf("hold without a bus = %v", err)
	}
	if st := sessions.rebound[1]; !st.Held {
		t.Errorf("hold without a bus rebound %+v", st)
	}
	if _, err := engs.Finish(ctx, eng.ID, "complete", nil); err != nil {
		t.Fatal(err)
	}
	if n, err := c.Refresh(ctx, eng.ID); err != nil || n != 0 {
		t.Errorf("Refresh a finished engagement = %d, %v", n, err)
	}
	if _, err := c.Refresh(ctx, 1<<40); !errors.Is(err, pgdb.ErrNotFound) {
		t.Errorf("Refresh an unknown engagement = %v", err)
	}
	var none *Controller
	if n, err := none.Refresh(ctx, eng.ID); n != 0 || err != nil {
		t.Error("nil controller Refresh")
	}
	if n, err := none.RefreshAuthorization(ctx, a.ID); n != 0 || err != nil {
		t.Error("nil controller RefreshAuthorization")
	}
}
