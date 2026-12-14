package builtin

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/execgate"
	"tester-harness/internal/mcp"
	"tester-harness/internal/testkit/pgtest"
)

var errRefused = errors.New("tool refused")

func TestSessionTargetPinEndToEnd(t *testing.T) {
	t.Parallel()
	pool, err := pgdb.New(context.Background(), pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatalf("postgres.New: %v", err)
	}
	t.Cleanup(pool.Close)
	approvals := pgdb.NewApprovals(pool)

	srv := mcp.NewServer(zap.NewNop())
	registerEngagementTools(srv, nil, pool, nil, nil, nil, false, false,
		execgate.OperatorApproval{Gate: approvals, Timeout: 30 * time.Second, Poll: 20 * time.Millisecond}, nil, zap.NewNop())
	srv.SetTargetRefResolver(pgdb.NewTargetRefs(pool).TargetIDs)

	conn := srv.GatewayConnection(mcp.ClientIdentity{Key: "admin"}, "")
	ctx := mcp.WithConnection(context.Background(), conn)
	call := func(tool string, args map[string]interface{}) (string, error) {
		t.Helper()
		res, _, err := srv.CallToolFromGateway(ctx, conn, tool, args)
		if err != nil {
			return "", err
		}
		if res.IsError {
			return res.Content[0].Text, errRefused
		}
		return res.Content[0].Text, nil
	}
	start := func(name, target string) (int64, error) {
		t.Helper()
		text, err := call(mcp.ToolStartEngagement, map[string]interface{}{"name": name, "target": target})
		if err != nil {
			return 0, err
		}
		var out map[string]interface{}
		mustJSONInto(t, text, &out)
		id, _ := out["id"].(float64)
		return int64(id), nil
	}
	pending := func(engID int64) int {
		reqs, _ := approvals.List(context.Background(), "", engID, 50)
		return len(reqs)
	}

	// First engagement pins the session; a second one on the same target needs no approval.
	a, err := start("A", "a.example.com")
	if err != nil {
		t.Fatalf("first engagement: %v", err)
	}
	if pin, _, _ := conn.Pin(); pin == "" {
		t.Fatal("binding an engagement must pin the session")
	}
	a2, err := start("A retest", "a.example.com")
	if err != nil || pending(a) != 0 {
		t.Fatalf("same-target engagement should start without approval: %v", err)
	}

	// A different target is held for approval; denied, nothing starts.
	decided := operatorDecides(t, approvals, a2, false)
	if text, err := call(mcp.ToolStartEngagement, map[string]interface{}{"name": "B", "target": "b.example.com"}); err == nil || !strings.Contains(text, "pinned") {
		t.Fatalf("cross-target start must be refused when denied, got %q %v", text, err)
	}
	if req := <-decided; req.Args["to_target"] != "b.example.com" {
		t.Errorf("operator should see the requested target, got %v", req.Args)
	}
	if _, err := call(mcp.ToolGetEngagement, map[string]interface{}{"id": a}); err != nil {
		t.Fatalf("own-target engagement must stay readable: %v", err)
	}

	// Approved: B starts and the session re-pins to B's target.
	decided = operatorDecides(t, approvals, a2, true)
	b, err := start("B", "b.example.com")
	<-decided
	if err != nil {
		t.Fatalf("approved cross-target start failed: %v", err)
	}
	if _, err := call(mcp.ToolGetEngagement, map[string]interface{}{"id": a}); err == nil || !strings.Contains(err.Error(), "different target") {
		t.Fatalf("after re-pinning to B, engagement A must be refused, got %v", err)
	}
	if _, err := call(mcp.ToolDiffEngagements, map[string]interface{}{"baseline_engagement_id": a, "current_engagement_id": b}); err == nil {
		t.Fatal("a diff that reaches the other target must be refused")
	}
	if text, err := call(mcp.ToolGetAssetGraph, map[string]interface{}{"engagement_id": a}); err == nil || !strings.Contains(err.Error(), "different target") {
		t.Fatalf("another target's asset graph must be refused, got %q %v", text, err)
	}
	for _, args := range []map[string]interface{}{{"engagement_id": b}, {}} {
		if text, err := call(mcp.ToolGetAssetGraph, args); err != nil || !strings.Contains(text, `"engagement_id": `+strconv.FormatInt(b, 10)+",") {
			t.Fatalf("the session's own asset graph (%v) = %q, %v", args, text, err)
		}
	}

	// Finishing B unbinds but does not unpin.
	if _, err := call(mcp.ToolFinishEngagement, map[string]interface{}{"id": b, "status": "complete"}); err != nil {
		t.Fatalf("finish own engagement: %v", err)
	}
	if _, err := call(mcp.ToolGetEngagement, map[string]interface{}{"id": a}); err == nil {
		t.Fatal("finishing must not unpin the session")
	}
	if _, err := call(mcp.ToolFinishEngagement, map[string]interface{}{"id": a, "status": "complete"}); err == nil {
		t.Fatal("finishing another target's engagement must be refused")
	}
}
