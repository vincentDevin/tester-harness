package mcp

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"
)

// pinFixture: engagement 1 is on target "tA", engagement 2 on "tB", job 7 has no
// engagement, engagement 99 does not exist.
func pinFixture(t *testing.T) (*Server, *Connection, *[]string) {
	t.Helper()
	s := NewServer(zap.NewNop())
	var called []string
	ok := func(context.Context, map[string]interface{}) (*toolapi.ToolResult, error) {
		return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: "ok"}}}, nil
	}
	for _, name := range []string{ToolGetEngagement, ToolDiffEngagements, ToolScheduleList, ToolScheduleRunNow, ToolFinishEngagement} {
		name := name
		s.RegisterTool(toolapi.Tool{Name: name}, func(ctx context.Context, a map[string]interface{}) (*toolapi.ToolResult, error) {
			called = append(called, name)
			return ok(ctx, a)
		})
	}
	s.SetTargetRefResolver(func(_ context.Context, kind, ref string) ([]string, error) {
		switch kind + ":" + ref {
		case "engagement:1":
			return []string{"tA"}, nil
		case "engagement:2":
			return []string{"tB"}, nil
		case "job:7":
			return []string{""}, nil
		case "engagement:500":
			return nil, errors.New("db down")
		}
		return nil, nil
	})
	conn := newConnection("c1", "", transportStreamableHTTP, "", time.Now())
	return s, conn, &called
}

func call(t *testing.T, s *Server, conn *Connection, tool string, args map[string]interface{}) error {
	t.Helper()
	_, _, err := s.executeTool(WithConnection(context.Background(), conn), tool, args, execSourceMCPExternal, conn)
	return err
}

func TestUnpinnedSessionIsUnrestricted(t *testing.T) {
	s, conn, called := pinFixture(t)
	if err := call(t, s, conn, ToolGetEngagement, map[string]interface{}{"id": float64(2)}); err != nil {
		t.Fatalf("a session that never bound an engagement is not pinned: %v", err)
	}
	if err := call(t, s, conn, ToolScheduleList, nil); err != nil || len(*called) != 2 {
		t.Fatalf("unpinned list must run, got %v (called %v)", err, *called)
	}
}

func TestPinnedSessionConfinedToItsTarget(t *testing.T) {
	s, conn, called := pinFixture(t)
	conn.Bind(1, "tA", "a.example.com", sandbox.Scope{})

	if err := call(t, s, conn, ToolGetEngagement, map[string]interface{}{"id": float64(1)}); err != nil {
		t.Errorf("same-target reference must be allowed: %v", err)
	}
	if err := call(t, s, conn, ToolGetEngagement, map[string]interface{}{"id": float64(99)}); err != nil {
		t.Errorf("an unknown id has nothing to protect and is left to the tool: %v", err)
	}
	for _, c := range []struct {
		tool string
		args map[string]interface{}
		want string
	}{
		{ToolGetEngagement, map[string]interface{}{"id": float64(2)}, "different target"},
		{ToolDiffEngagements, map[string]interface{}{"baseline_engagement_id": float64(1), "current_engagement_id": float64(2)}, "different target"},
		{ToolScheduleRunNow, map[string]interface{}{"id": float64(7)}, "different target"},
		{ToolScheduleList, map[string]interface{}{}, "pass `engagement_id`"},
		{ToolGetEngagement, map[string]interface{}{"id": float64(500)}, "could not verify"},
	} {
		err := call(t, s, conn, c.tool, c.args)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s %v: err = %v, want refusal containing %q", c.tool, c.args, err, c.want)
		}
	}
	if len(*called) != 2 {
		t.Errorf("refused calls must not reach the handler; handlers ran %d times: %v", len(*called), *called)
	}
}

func TestPinSurvivesFinish(t *testing.T) {
	s, conn, _ := pinFixture(t)
	conn.Bind(1, "tA", "a.example.com", sandbox.Scope{})
	conn.Unbind()
	if id, _, _ := conn.Snapshot(); id != 0 {
		t.Fatal("Unbind should clear the engagement binding")
	}
	if err := call(t, s, conn, ToolGetEngagement, map[string]interface{}{"id": float64(2)}); err == nil {
		t.Fatal("finishing must not unpin: another target's engagement stays off limits")
	}
}

func TestPinnedSessionWithoutResolverFailsClosed(t *testing.T) {
	s, conn, _ := pinFixture(t)
	s.SetTargetRefResolver(nil)
	conn.Bind(1, "tA", "a.example.com", sandbox.Scope{})
	if err := call(t, s, conn, ToolGetEngagement, map[string]interface{}{"id": float64(1)}); err == nil {
		t.Fatal("without a resolver a pinned session's references cannot be verified and must be refused")
	}
}

func TestRefKindsMatchTheStore(t *testing.T) {
	// internal/database/postgres targetRefQueries is keyed by these literals.
	for got, want := range map[string]string{RefEngagement: "engagement", RefJob: "job", RefObjective: "objective",
		RefFinding: "finding", RefAttempt: "attempt", RefTest: "persistence_test", RefObservation: "observation", RefTargetName: "target"} {
		if got != want {
			t.Errorf("ref kind %q drifted from the store's %q", got, want)
		}
	}
}

func TestUncoveredEngagementRefsFlagsNewArguments(t *testing.T) {
	s := NewServer(zap.NewNop())
	noop := func(context.Context, map[string]interface{}) (*toolapi.ToolResult, error) {
		return &toolapi.ToolResult{}, nil
	}
	props := func(names ...string) map[string]interface{} {
		p := map[string]interface{}{}
		for _, n := range names {
			p[n] = map[string]interface{}{"type": "integer"}
		}
		return map[string]interface{}{"type": "object", "properties": p}
	}
	s.RegisterTool(toolapi.Tool{Name: ToolDiffEngagements, InputSchema: props("baseline_engagement_id", "current_engagement_id")}, noop)
	s.RegisterTool(toolapi.Tool{Name: "new_tool", InputSchema: props("engagement_id", "job_id", "source_finding_id", "name")}, noop)

	got := s.UncoveredEngagementRefs()
	want := []string{"new_tool.engagement_id", "new_tool.job_id", "new_tool.source_finding_id"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("UncoveredEngagementRefs = %v, want %v (declared arguments must not be reported)", got, want)
	}
}
