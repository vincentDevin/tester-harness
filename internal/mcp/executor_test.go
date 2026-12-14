package mcp

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"go.uber.org/zap"
)

func staticTool(text string) toolapi.ToolHandler {
	return func(context.Context, map[string]any) (*toolapi.ToolResult, error) {
		return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: text}}}, nil
	}
}

type fakeStorage struct {
	mu       sync.Mutex
	saved    []string // statuses at save time
	saveErr  error
	loadErr  error
	stored   map[string]*toolapi.ToolExecution
	stats    map[string]*toolapi.ToolStats
	statsErr error
	updates  []string
}

func (f *fakeStorage) SaveToolExecution(e *toolapi.ToolExecution) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.saved = append(f.saved, e.Status)
	if f.stored == nil {
		f.stored = map[string]*toolapi.ToolExecution{}
	}
	cp := *e
	f.stored[e.ID] = &cp
	return f.saveErr
}
func (f *fakeStorage) LoadToolExecutions() ([]*toolapi.ToolExecution, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.loadErr != nil {
		return nil, f.loadErr
	}
	var out []*toolapi.ToolExecution
	for _, e := range f.stored {
		out = append(out, e)
	}
	return out, nil
}
func (f *fakeStorage) GetToolExecution(id string) (*toolapi.ToolExecution, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if e, ok := f.stored[id]; ok {
		return e, nil
	}
	return nil, errors.New("not found")
}
func (f *fakeStorage) SaveToolStats(string, *toolapi.ToolStats) error { return nil }
func (f *fakeStorage) LoadToolStats() (map[string]*toolapi.ToolStats, error) {
	return f.stats, f.statsErr
}
func (f *fakeStorage) UpdateToolStats(name string, _, ok, failed int, _ *time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.updates = append(f.updates, name)
	return f.statsErr
}

func TestExecuteToolOutcomes(t *testing.T) {
	t.Parallel()
	s := NewServer(zap.NewNop())
	ctx := context.Background()

	s.RegisterTool(toolapi.Tool{Name: "ok"}, staticTool("fine"))
	s.RegisterTool(toolapi.Tool{Name: "boom"}, func(context.Context, map[string]any) (*toolapi.ToolResult, error) {
		return nil, errors.New("handler exploded")
	})
	s.RegisterTool(toolapi.Tool{Name: "soft_fail"}, func(context.Context, map[string]any) (*toolapi.ToolResult, error) {
		return &toolapi.ToolResult{IsError: true, Content: []toolapi.Content{{Type: "text", Text: "bad input"}}}, nil
	})
	s.RegisterTool(toolapi.Tool{Name: "soft_fail_empty"}, func(context.Context, map[string]any) (*toolapi.ToolResult, error) {
		return &toolapi.ToolResult{IsError: true}, nil
	})
	s.RegisterTool(toolapi.Tool{Name: "nil_result"}, func(context.Context, map[string]any) (*toolapi.ToolResult, error) {
		return nil, nil
	})

	if _, _, err := s.CallTool(ctx, "missing", nil); err == nil || !strings.Contains(err.Error(), "tool missing not found") {
		t.Errorf("missing tool err = %v", err)
	}

	res, id, err := s.CallTool(ctx, "ok", map[string]any{"k": "v"})
	if err != nil || id == "" || res.Content[0].Text != "fine" {
		t.Fatalf("ok call: %v %q %v", res, id, err)
	}
	ex, found := s.GetExecution(id)
	if !found || ex.Status != "completed" || ex.Arguments["k"] != "v" || ex.EndTime == nil {
		t.Errorf("execution = %+v", ex)
	}

	_, id, err = s.CallTool(ctx, "boom", nil)
	if err == nil || id == "" {
		t.Fatalf("boom: %q %v", id, err)
	}
	if ex, _ := s.GetExecution(id); ex.Status != "failed" || ex.Error != "handler exploded" {
		t.Errorf("failed execution = %+v", ex)
	}

	res, id, err = s.CallTool(ctx, "soft_fail", nil)
	if err != nil || !res.IsError {
		t.Fatalf("soft_fail: %v %v", res, err)
	}
	if ex, _ := s.GetExecution(id); ex.Status != "failed" || ex.Error != "bad input" {
		t.Errorf("soft-failed execution = %+v", ex)
	}
	_, id, _ = s.CallTool(ctx, "soft_fail_empty", nil)
	if ex, _ := s.GetExecution(id); ex.Error != "tool execution returned error result" {
		t.Errorf("empty soft failure error = %q", ex.Error)
	}

	res, _, err = s.CallTool(ctx, "nil_result", nil)
	if err != nil || !strings.Contains(res.Content[0].Text, "no result returned") {
		t.Errorf("nil result = %v %v", res, err)
	}

	if _, found := s.GetExecution("nope"); found {
		t.Error("unknown execution id found")
	}
	if got := len(s.GetAllExecutions()); got != 5 {
		t.Errorf("executions = %d, want 5", got)
	}

	stats := s.GetStats()
	if st := stats["ok"]; st == nil || st.TotalCalls != 1 || st.SuccessCalls != 1 {
		t.Errorf("ok stats = %+v", st)
	}
	if st := stats["boom"]; st == nil || st.FailedCalls != 1 || st.LastCallTime == nil {
		t.Errorf("boom stats = %+v", st)
	}
	stats["ok"].TotalCalls = 99 // GetStats hands out copies
	if s.GetStats()["ok"].TotalCalls != 1 {
		t.Error("GetStats must return copies")
	}
	if got := len(s.GetAllTools()); got != 5 {
		t.Errorf("tools = %d", got)
	}
}

func TestExecutionHistoryIsCapped(t *testing.T) {
	t.Parallel()
	s := NewServer(zap.NewNop())
	s.maxExecutionsInMemory = 3
	s.RegisterTool(toolapi.Tool{Name: "ok"}, staticTool("x"))
	var ids []string
	for i := 0; i < 6; i++ {
		_, id, err := s.CallTool(context.Background(), "ok", nil)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if got := len(s.GetAllExecutions()); got != 3 {
		t.Errorf("kept %d executions, want 3", got)
	}
	if _, found := s.GetExecution(ids[0]); found {
		t.Error("oldest execution must be evicted")
	}
	if _, found := s.GetExecution(ids[5]); !found {
		t.Error("newest execution must be kept")
	}
}

func TestExecuteToolWithStorage(t *testing.T) {
	t.Parallel()
	st := &fakeStorage{stats: map[string]*toolapi.ToolStats{"ok": {ToolName: "ok", TotalCalls: 5}}}
	s := NewServerWithStorage(zap.NewNop(), st)
	s.RegisterTool(toolapi.Tool{Name: "ok"}, staticTool("x"))

	_, id, err := s.CallTool(context.Background(), "ok", nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(st.saved, ",") != "running,completed" || len(st.updates) != 1 || st.updates[0] != "ok" {
		t.Errorf("saved %v updates %v", st.saved, st.updates)
	}
	if ex, found := s.GetExecution(id); !found || ex.Status != "completed" {
		t.Errorf("storage-backed GetExecution = %+v %v", ex, found)
	}
	if got := s.GetAllExecutions(); len(got) != 1 || got[0].ID != id {
		t.Errorf("GetAllExecutions = %v", got)
	}
	if got := s.GetStats(); got["ok"].TotalCalls != 5 {
		t.Errorf("stats come from storage: %+v", got["ok"])
	}

	// Storage failures degrade to the in-memory view and never fail the call.
	st.saveErr, st.loadErr, st.statsErr = errors.New("db down"), errors.New("db down"), errors.New("db down")
	if _, _, err := s.CallTool(context.Background(), "ok", nil); err != nil {
		t.Errorf("storage failure failed the call: %v", err)
	}
	if got := s.GetAllExecutions(); got == nil {
		t.Error("GetAllExecutions fallback returned nil")
	}
	if _, ok := s.GetStats()["ok"]; ok {
		// fallback reads the in-memory table, which storage-mode never fills
		t.Error("stats fallback should be the (empty) memory table")
	}
}

func TestExecuteToolGates(t *testing.T) {
	t.Parallel()
	s := NewServer(zap.NewNop())
	s.RegisterTool(toolapi.Tool{Name: "scan"}, staticTool("scanned"))
	s.RegisterTool(toolapi.Tool{Name: ToolGetEngagement}, staticTool("eng"))
	ctx := context.Background()

	var gateCalls []string
	s.SetPaceGate(func(_ context.Context, eng int64, name string) error {
		gateCalls = append(gateCalls, name)
		if name == "scan" && eng == 42 {
			return errors.New("ceiling reached")
		}
		return nil
	})
	type ctxKey struct{}
	var decorated bool
	s.SetCallContext(func(c context.Context, _ int64) context.Context {
		decorated = true
		return context.WithValue(c, ctxKey{}, true)
	})

	conn := newConnection("c", "", transportStreamableHTTP, "", time.Now())
	if _, _, err := s.executeTool(WithConnection(ctx, conn), "scan", nil, execSourceMCPExternal, conn); err != nil {
		t.Fatal(err)
	}
	if !decorated || len(gateCalls) != 1 {
		t.Errorf("decorated %v gate calls %v", decorated, gateCalls)
	}

	conn.Bind(42, "", "example.com", sandbox.Scope{})
	_, _, err := s.executeTool(WithConnection(ctx, conn), "scan", nil, execSourceMCPExternal, conn)
	if err == nil || err.Error() != "ceiling reached" {
		t.Errorf("gated call err = %v", err)
	}
	// Control-plane tools skip the pace gate.
	if _, _, err := s.executeTool(WithConnection(ctx, conn), ToolGetEngagement, nil, execSourceMCPExternal, conn); err != nil {
		t.Errorf("control-plane call err = %v", err)
	}
	if len(gateCalls) != 2 {
		t.Errorf("gate calls = %v; control-plane tool must not be gated", gateCalls)
	}
}

func TestExecuteToolSandboxRouter(t *testing.T) {
	t.Parallel()
	s := NewServer(zap.NewNop())
	s.RegisterTool(toolapi.Tool{Name: "scan"}, staticTool("x"))
	s.RegisterTool(toolapi.Tool{Name: ToolGetEngagement}, staticTool("x"))

	var mu sync.Mutex
	creates := map[bool]int{}
	failFor := int64(-1)
	s.SetSandboxRouter(func(ctx context.Context, eng int64, create bool) (context.Context, error) {
		mu.Lock()
		creates[create]++
		mu.Unlock()
		if eng == failFor {
			return nil, errors.New("no sandbox")
		}
		return ctx, nil
	})
	ctx := context.Background()
	if _, _, err := s.CallTool(ctx, "scan", nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CallTool(ctx, ToolGetEngagement, nil); err != nil {
		t.Fatal(err)
	}
	if creates[true] != 1 || creates[false] != 1 {
		t.Errorf("router create flags = %v; only execution tools create", creates)
	}
	failFor = 0
	if _, _, err := s.CallTool(ctx, "scan", nil); err == nil || err.Error() != "no sandbox" {
		t.Errorf("router error = %v", err)
	}
}

func TestExecuteToolInheritedACL(t *testing.T) {
	t.Parallel()
	s := NewServer(zap.NewNop())
	s.RegisterTool(toolapi.Tool{Name: "allowed"}, staticTool("x"))
	s.RegisterTool(toolapi.Tool{Name: "other"}, staticTool("x"))
	var rejected []string
	s.SetToolACLObserver(func(_ context.Context, tool, _ string) { rejected = append(rejected, tool) })

	// A wrapper handler that nests a call to a tool outside the caller's role.
	s.RegisterTool(toolapi.Tool{Name: ToolDiscoverySweep}, func(ctx context.Context, _ map[string]any) (*toolapi.ToolResult, error) {
		if _, _, err := s.CallTool(ctx, "allowed", nil); err != nil {
			return nil, err
		}
		_, _, err := s.CallTool(ctx, "other", nil)
		if err == nil {
			t.Error("nested call outside the caller's role must be refused")
			return nil, nil
		}
		return textResult(err.Error()), nil
	})
	conn := newConnection("c", "", transportStreamableHTTP, "", time.Now())
	conn.SetToolACL([]string{"allowed"})
	ctx := WithConnection(context.Background(), conn)
	res, _, err := s.executeTool(ctx, ToolDiscoverySweep, nil, execSourceMCPExternal, conn)
	if err != nil || !strings.Contains(res.Content[0].Text, `"other" is not permitted`) {
		t.Errorf("wrapper result = %v %v", res, err)
	}
	if len(rejected) != 1 || rejected[0] != "other" {
		t.Errorf("observer saw %v", rejected)
	}

	// An already-inherited ACL is not replaced by a nested wrapper.
	inner := withInheritedACL(ctx, conn, ToolDiscoverySweep)
	if got := withInheritedACL(inner, newConnection("d", "", "", "", time.Now()), ToolScheduleRunNow); got != inner {
		t.Error("nested wrapper replaced the inherited ACL")
	}
}

func textResult(s string) *toolapi.ToolResult {
	return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: s}}}
}

func TestTargetPinObserver(t *testing.T) {
	t.Parallel()
	s := NewServer(zap.NewNop())
	s.NotifyTargetPinRefusal(nil, "tool", "reason") // no observer: no-op

	type seen struct {
		tool, reason string
		conn         *Connection
	}
	var got []seen
	s.SetTargetPinObserver(func(ctx context.Context, tool, reason string) {
		got = append(got, seen{tool, reason, ConnectionFromContext(ctx)})
	})
	conn := newConnection("c", "", "", "", time.Now())
	s.NotifyTargetPinRefusal(conn, "get_engagement", "other target")
	s.NotifyTargetPinRefusal(nil, "t2", "r2")
	if len(got) != 2 || got[0].conn != conn || got[0].tool != "get_engagement" || got[1].conn != nil || got[1].reason != "r2" {
		t.Errorf("observer calls = %+v", got)
	}

	// The wire path notifies on a refused call.
	s2, pinConn, _ := pinFixture(t)
	var refusals []string
	s2.SetTargetPinObserver(func(_ context.Context, tool, _ string) { refusals = append(refusals, tool) })
	pinConn.PinTo(1, "tA", "a")
	if err := call(t, s2, pinConn, ToolGetEngagement, map[string]any{"id": 2}); err == nil {
		t.Fatal("cross-target call must be refused")
	}
	if len(refusals) != 1 || refusals[0] != ToolGetEngagement {
		t.Errorf("refusals = %v", refusals)
	}
}

func TestToolACLObserverWithoutConnection(t *testing.T) {
	t.Parallel()
	s := NewServer(zap.NewNop())
	s.notifyToolACLReject(nil, "x", "y") // no observer
	called := false
	s.SetToolACLObserver(func(ctx context.Context, _, _ string) { called = ConnectionFromContext(ctx) == nil })
	s.notifyToolACLReject(nil, "x", "y")
	if !called {
		t.Error("observer not called without a connection")
	}
}

func TestToolResultToSDK(t *testing.T) {
	t.Parallel()
	nilRes := toolResultToSDK(nil)
	if tc, ok := nilRes.Content[0].(*sdk.TextContent); !ok || !strings.Contains(tc.Text, "no result returned") || nilRes.IsError {
		t.Errorf("nil result = %+v", nilRes)
	}
	r := toolResultToSDK(&toolapi.ToolResult{IsError: true, Content: []toolapi.Content{{Text: "a"}, {Text: "b"}}})
	if !r.IsError || len(r.Content) != 2 || r.Content[1].(*sdk.TextContent).Text != "b" {
		t.Errorf("result = %+v", r)
	}
}

func TestRegisteredToolFailureIsToolError(t *testing.T) {
	t.Parallel()
	s, ts := newTestServer(t)
	s.RegisterTool(toolapi.Tool{Name: "fails"}, func(context.Context, map[string]any) (*toolapi.ToolResult, error) {
		return nil, errors.New("kaput")
	})
	sid := openSession(t, ts)

	r := rpc(t, ts, "POST", sid, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fails"}}`)
	content, _ := r.result()["content"].([]any)
	if r.result()["isError"] != true || len(content) != 1 ||
		content[0].(map[string]any)["text"] != "tool execution failed: kaput" {
		t.Errorf("reply = %v", r.msg)
	}
	bad := rpc(t, ts, "POST", sid, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":"not-an-object"}}`)
	if bad.msg["error"] == nil && bad.result()["isError"] != true {
		t.Errorf("non-object arguments accepted: %v", bad.msg)
	}
}

func TestOnInitializedWithoutConnection(t *testing.T) {
	t.Parallel()
	s := NewServer(zap.NewNop())
	notified := false
	s.SetConnObserver(func(*Connection) { notified = true }, nil)
	s.onInitialized(context.Background(), &sdk.InitializedRequest{})
	if notified {
		t.Error("no connection: observer must not fire")
	}
	conn := newConnection("c", "", "", "", time.Now())
	s.onInitialized(WithConnection(context.Background(), conn), &sdk.InitializedRequest{})
	if !notified {
		t.Error("observer not fired for a session with a connection")
	}
}

func TestConnectionPinning(t *testing.T) {
	t.Parallel()
	c := newConnection("c", "", "", "", time.Now())
	if c.PinTo(1, "", "x") {
		t.Error("empty target id must not pin")
	}
	if !c.PinTo(1, "tA", "a") {
		t.Fatal("unpinned session must accept a pin")
	}
	if !c.PinTo(2, "tA", "a") {
		t.Error("re-pinning the same target is allowed")
	}
	if c.PinTo(3, "tB", "b") {
		t.Error("pinned session must refuse another target")
	}
	if id, name, eng := c.Pin(); id != "tA" || name != "a" || eng != 2 {
		t.Errorf("pin = %q %q %d", id, name, eng)
	}
	c.Repin(5, "tB", "b")
	if id, name, eng := c.Pin(); id != "tB" || name != "b" || eng != 5 {
		t.Errorf("repin = %q %q %d", id, name, eng)
	}

	c.SetDefaultToolACL([]string{"a"})
	c.SetDefaultToolACL(nil)
	if _, bound := c.ToolACLIfBound(); bound {
		t.Error("clearing the default ACL must unbind")
	}
}

func TestSessionRegistryEdges(t *testing.T) {
	t.Parallel()
	s := NewServer(zap.NewNop())
	s.bindSession("", newConnection("c", "", "", "", time.Now()))
	s.bindSession("sid", nil)
	if s.connectionBySession("sid") != nil || s.connectionBySession("") != nil {
		t.Error("empty bindings must not register")
	}
	s.removeConnection("unknown") // no panic, no observer
	s.bySession = nil
	c := newConnection("c", "", "", "", time.Now())
	s.bindSession("sid", c)
	if s.connectionBySession("sid") != c || c.SessionID() != "sid" {
		t.Error("bindSession must lazily create the map")
	}
}

func TestRefValueKinds(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in   any
		want string
		ok   bool
	}{
		{nil, "", false},
		{"  ", "", false},
		{" 12 ", "12", true},
		{float64(7), "7", true},
		{int(8), "8", true},
		{int64(9), "9", true},
		{stringerNum("10"), "10", true},
		{true, "true", true},
	}
	for _, tc := range cases {
		got, ok := refValue(tc.in)
		if got != tc.want || ok != tc.ok {
			t.Errorf("refValue(%#v) = %q,%v; want %q,%v", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

type stringerNum string

func (n stringerNum) String() string { return string(n) }
