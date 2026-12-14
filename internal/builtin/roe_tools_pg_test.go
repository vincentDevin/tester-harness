package builtin

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/execgate"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/signoff"
	"tester-harness/internal/testkit/pgtest"
)

// bindingSessions rebinds one test binding the way mcp.Server rebinds sessions.
type bindingSessions struct{ b *sandbox.Binding }

func (s bindingSessions) RebindEngagement(id int64, st sandbox.EngagementState) int {
	if got, tid, target := s.b.Snapshot(); got == id {
		sandbox.BindTo(s.b, id, tid, target, st)
		return 1
	}
	return 0
}

// TestRoEFromPlanToSignOff walks #58's path: an engagement starts planned
// with its scope as draft v1, the agent completes the draft, the operator
// signs, and the session leaves planned under the signed scope.
func TestRoEFromPlanToSignOff(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	srv := mcp.NewServer(zap.NewNop())
	bus := &captureBus{}
	registerEngagementTools(srv, nil, pool, bus, nil, nil, false, true, execgate.OperatorApproval{}, nil, zap.NewNop())
	roes := pgdb.NewRoEs(pool)
	registerRoETools(srv, roes, bus, zap.NewNop())

	call := func(ctx context.Context, tool string, args map[string]any) (map[string]any, string, bool) {
		t.Helper()
		res, _, err := srv.CallTool(ctx, tool, args)
		if err != nil {
			t.Fatalf("%s: %v", tool, err)
		}
		var out map[string]any
		_ = json.Unmarshal([]byte(res.Content[0].Text), &out)
		return out, res.Content[0].Text, res.IsError
	}

	if _, text, isErr := call(ctx, mcp.ToolProposeRoE, map[string]any{"document": map[string]any{}}); !isErr || !strings.Contains(text, "start_engagement") {
		t.Errorf("propose_roe unbound = %s", text)
	}
	if _, _, isErr := call(ctx, mcp.ToolGetRoE, nil); !isErr {
		t.Error("get_roe unbound should fail")
	}

	b := sandbox.NewBinding()
	bound := sandbox.WithBinder(ctx, b)
	started, _, isErr := call(bound, mcp.ToolStartEngagement, map[string]any{
		"name": "roe flow", "target": "app.example.com", "scope": map[string]any{"hostnames": []any{"app.example.com", "extra.example.com"}}})
	if isErr || started["status"] != pgdb.EngagementPlanned || !b.Planned() || !strings.Contains(started["message"].(string), "propose_roe") {
		t.Fatalf("start = %v", started)
	}
	engID := int64(started["id"].(float64))
	v1, err := roes.Draft(ctx, engID)
	if err != nil || !strings.Contains(string(v1.Document), "extra.example.com") || v1.Version != 1 {
		t.Fatalf("draft v1 from the start scope = %+v, %v", v1, err)
	}

	got, _, _ := call(bound, mcp.ToolGetRoE, nil)
	if got["planned"] != true || got["current"] != nil || got["draft"] == nil {
		t.Errorf("get_roe while planned = %v", got)
	}

	if _, text, isErr := call(bound, mcp.ToolProposeRoE, map[string]any{"document": map[string]any{"scopes": map[string]any{}}}); !isErr || !strings.Contains(text, "unknown field") {
		t.Errorf("an invalid draft = %s", text)
	}
	proposed, _, isErr := call(bound, mcp.ToolProposeRoE, map[string]any{
		"document": map[string]any{
			"scope": map[string]any{"hostnames": []any{"app.example.com"}},
			"tools": []any{map[string]any{"match_type": "argv", "pattern": `["ffuf"]`, "action": "allow", "reason": "content discovery"}},
			"opsec": "stealth",
		},
		"narrative": "Web app only; content discovery and auth testing.",
	})
	if isErr || proposed["ready_to_sign"] != true || proposed["version"].(float64) != 1 {
		t.Fatalf("propose_roe = %v", proposed)
	}
	if bus.count() == 0 || bus.last().Type != "roe_drafted" {
		t.Errorf("no roe_drafted event")
	}

	signer := signoff.New(roes, bindingSessions{b}, nil, bus, signoff.Policy{}, zap.NewNop())
	out, err := signer.Sign(ctx, engID, signoff.SignInput{SignedBy: "operator", Attestation: "reviewed against the client's authorization"})
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	sc, _ := sandbox.ScopeFromContext(bound)
	if b.Planned() || len(sc.Hostnames) != 1 || sc.Hostnames[0] != "app.example.com" || !out.Activated || out.Rules != 1 {
		t.Errorf("after sign-off: planned=%v scope=%+v out=%+v", b.Planned(), sc, out)
	}
	got, _, _ = call(bound, mcp.ToolGetRoE, nil)
	if cur, _ := got["current"].(map[string]any); got["planned"] != false || cur == nil || cur["content_hash"] == "" || got["draft"] != nil ||
		cur["assurance"] != pgdb.AssuranceAttested || !strings.Contains(got["message"].(string), "attested by operator, unsigned") {
		t.Errorf("get_roe after sign-off = %v", got)
	}
}
