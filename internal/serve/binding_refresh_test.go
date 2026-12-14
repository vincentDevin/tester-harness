package serve

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
)

type fakeEngagementStates struct {
	mu     sync.Mutex
	states map[int64]pgdb.Engagement
	err    error
	reads  []int64
}

func (f *fakeEngagementStates) Get(_ context.Context, id int64) (pgdb.Engagement, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads = append(f.reads, id)
	if f.err != nil {
		return pgdb.Engagement{}, f.err
	}
	eng, ok := f.states[id]
	if !ok {
		return pgdb.Engagement{}, pgdb.ErrNotFound
	}
	return eng, nil
}

type fakeBoundSessions struct {
	conns   []mcp.ConnectionInfo
	rebound map[int64]sandbox.EngagementState
	unbound []int64
}

func (f *fakeBoundSessions) ListConnections() []mcp.ConnectionInfo { return f.conns }

func (f *fakeBoundSessions) RebindEngagement(id int64, st sandbox.EngagementState) int {
	if f.rebound == nil {
		f.rebound = map[int64]sandbox.EngagementState{}
	}
	f.rebound[id] = st
	return 1
}

func (f *fakeBoundSessions) UnbindEngagement(id int64) int {
	f.unbound = append(f.unbound, id)
	return 1
}

func int64Ptr(v int64) *int64 { return &v }

func TestBindingRefreshAppliesStoredState(t *testing.T) {
	t.Parallel()
	ended := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	source := &fakeEngagementStates{states: map[int64]pgdb.Engagement{
		7: {
			ID: 7, Status: pgdb.EngagementInProgress,
			Scope:        json.RawMessage(`{"hostnames":["app.example.com"]}`),
			CurrentRoEID: int64Ptr(9), CurrentSignoffID: int64Ptr(3),
			HeldAt: &ended, HoldReason: "client asked to pause",
			AuthorizationID: int64Ptr(4),
		},
		8: {ID: 8, Status: "complete", FinishedAt: &ended},
	}}
	sessions := &fakeBoundSessions{conns: []mcp.ConnectionInfo{
		{ID: "a", EngagementID: 7}, {ID: "b", EngagementID: 7},
		{ID: "c", EngagementID: 8}, {ID: "d"},
	}}
	b := newBindingRefresh(source, sessions, time.Second, zap.NewNop())
	if b == nil {
		t.Fatal("newBindingRefresh = nil")
	}
	b.refresh(context.Background())

	if len(source.reads) != 2 || source.reads[0] != 7 || source.reads[1] != 8 {
		t.Fatalf("reads = %v, want each bound engagement once in order", source.reads)
	}
	st, ok := sessions.rebound[7]
	if !ok {
		t.Fatal("engagement 7 was not rebound")
	}
	if len(st.Scope.Hostnames) != 1 || st.Scope.Hostnames[0] != "app.example.com" {
		t.Errorf("rebound scope = %+v", st.Scope)
	}
	if st.RoE != (sandbox.RoERef{RoEID: 9, SignoffID: 3}) {
		t.Errorf("rebound RoE = %+v", st.RoE)
	}
	if !st.Held || st.HoldReason != "client asked to pause" {
		t.Errorf("rebound hold = %v %q", st.Held, st.HoldReason)
	}
	if st.Planned {
		t.Error("in-progress engagement rebound as planned")
	}
	if st.Authorization.ID != 4 {
		t.Errorf("rebound authorization = %+v", st.Authorization)
	}
	if _, ok := sessions.rebound[8]; ok {
		t.Error("a finished engagement was rebound instead of unbound")
	}
	if len(sessions.unbound) != 1 || sessions.unbound[0] != 8 {
		t.Errorf("unbound = %v, want the finished engagement", sessions.unbound)
	}
}

func TestBindingRefreshKeepsBindingOnTransientErrors(t *testing.T) {
	t.Parallel()
	source := &fakeEngagementStates{err: errors.New("connection reset")}
	sessions := &fakeBoundSessions{conns: []mcp.ConnectionInfo{{ID: "a", EngagementID: 7}}}
	b := newBindingRefresh(source, sessions, time.Second, zap.NewNop())
	b.refresh(context.Background())
	if len(sessions.rebound) != 0 || len(sessions.unbound) != 0 {
		t.Fatalf("a read failure changed the binding: rebound=%v unbound=%v", sessions.rebound, sessions.unbound)
	}

	// A missing engagement unbinds instead.
	source = &fakeEngagementStates{states: map[int64]pgdb.Engagement{}}
	b = newBindingRefresh(source, sessions, time.Second, zap.NewNop())
	b.refresh(context.Background())
	if len(sessions.unbound) != 1 || sessions.unbound[0] != 7 {
		t.Fatalf("unbound = %v, want the missing engagement", sessions.unbound)
	}
}

func TestBindingRefreshInterval(t *testing.T) {
	t.Setenv(bindingRefreshIntervalEnv, "")
	if got := bindingRefreshInterval(nil); got != defaultBindingRefresh {
		t.Errorf("default interval = %v", got)
	}
	t.Setenv(bindingRefreshIntervalEnv, "250ms")
	if got := bindingRefreshInterval(nil); got != 250*time.Millisecond {
		t.Errorf("configured interval = %v", got)
	}
	t.Setenv(bindingRefreshIntervalEnv, "0")
	if got := bindingRefreshInterval(nil); got != 0 {
		t.Errorf("disabled interval = %v", got)
	}
	t.Setenv(bindingRefreshIntervalEnv, "not-a-duration")
	if got := bindingRefreshInterval(zap.NewNop()); got != defaultBindingRefresh {
		t.Errorf("invalid interval = %v, want the default", got)
	}
	if newBindingRefresh(&fakeEngagementStates{}, &fakeBoundSessions{}, 0, nil) != nil {
		t.Error("a zero interval must disable the refresher")
	}
	if newBindingRefresh(&fakeEngagementStates{}, &fakeBoundSessions{}, time.Second, nil) == nil {
		t.Error("a valid interval must enable the refresher")
	}
}

func TestBindingRefreshRunStopsWithContext(t *testing.T) {
	t.Parallel()
	source := &fakeEngagementStates{states: map[int64]pgdb.Engagement{
		7: {ID: 7, Status: pgdb.EngagementInProgress, Scope: json.RawMessage(`{}`)},
	}}
	sessions := &fakeBoundSessions{conns: []mcp.ConnectionInfo{{ID: "a", EngagementID: 7}}}
	b := newBindingRefresh(source, sessions, 5*time.Millisecond, zap.NewNop())
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		b.run(ctx)
	}()
	<-done
	if len(sessions.rebound) == 0 {
		t.Fatal("the loop never refreshed a bound engagement")
	}
}

func TestBindingRefreshUnparseableScopeBindsWithoutIt(t *testing.T) {
	t.Parallel()
	source := &fakeEngagementStates{states: map[int64]pgdb.Engagement{
		7: {ID: 7, Status: pgdb.EngagementInProgress, Scope: json.RawMessage(`{"cidrs":`)},
	}}
	sessions := &fakeBoundSessions{conns: []mcp.ConnectionInfo{{ID: "a", EngagementID: 7}}}
	newBindingRefresh(source, sessions, time.Second, zap.NewNop()).refresh(context.Background())
	st, ok := sessions.rebound[7]
	if !ok {
		t.Fatal("engagement 7 was not rebound")
	}
	if !st.Scope.IsEmpty() {
		t.Errorf("unparseable scope rebound as %+v, want empty", st.Scope)
	}
}
