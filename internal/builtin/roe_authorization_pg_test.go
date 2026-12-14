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
	"tester-harness/internal/testkit/pgtest"
)

// TestRoEScopeAgainstAuthorization: an engagement and its RoE stay inside a
// machine-checked authorization, and the agent is told when nothing checks it.
func TestRoEScopeAgainstAuthorization(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	auths := pgdb.NewAuthorizations(pool)
	authorize := func(name string, scope *sandbox.TargetScope) int64 {
		a, _, err := auths.Create(ctx, pgdb.CreateAuthorizationInput{Title: name, ClientName: "Example Corp", Document: []byte(name), AttestedBy: "op", Scope: scope})
		if err != nil {
			t.Fatal(err)
		}
		return a.ID
	}
	scoped := authorize("scoped", &sandbox.TargetScope{Hostnames: []string{".example.com"}})
	plain := authorize("plain", nil)

	srv := mcp.NewServer(zap.NewNop())
	registerEngagementTools(srv, nil, pool, &captureBus{}, nil, auths, false, true, execgate.OperatorApproval{}, nil, zap.NewNop())
	registerRoETools(srv, pgdb.NewRoEs(pool), nil, zap.NewNop())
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
	start := func(auth int64, scope any) (context.Context, string, bool) {
		bound := sandbox.WithBinder(ctx, sandbox.NewBinding())
		args := map[string]any{"name": "fit", "target": "app.example.com", "scope": scope}
		if auth != 0 {
			args["authorization_id"] = auth
		}
		_, text, isErr := call(bound, mcp.ToolStartEngagement, args)
		return bound, text, isErr
	}
	hosts := func(h ...any) map[string]any { return map[string]any{"hostnames": h} }
	propose := func(ctx context.Context, h ...any) map[string]any {
		out, text, isErr := call(ctx, mcp.ToolProposeRoE, map[string]any{"document": map[string]any{"scope": hosts(h...)}})
		if isErr {
			t.Fatalf("propose_roe = %s", text)
		}
		return out
	}
	fitOf := func(out map[string]any) map[string]any {
		fit, _ := out["authorization"].(map[string]any)
		return fit
	}

	if _, text, isErr := start(scoped, hosts("app.other.test")); !isErr || !strings.Contains(text, "Engagement not started") || !strings.Contains(text, "app.other.test is outside") {
		t.Errorf("start outside the authorization = %s", text)
	}
	if _, text, isErr := start(scoped, map[string]any{"cidrs": "x"}); !isErr || !strings.Contains(text, "cannot be checked") {
		t.Errorf("start with a scope that cannot be checked = %s", text)
	}

	bound, text, isErr := start(scoped, hosts("app.example.com"))
	if isErr {
		t.Fatalf("start inside the authorization = %s", text)
	}
	out := propose(bound, "db.other.test")
	if fit := fitOf(out); out["ready_to_sign"] != false || fit["within_authorization"] != false || !strings.Contains(out["message"].(string), "db.other.test is outside") {
		t.Errorf("propose outside = %v", out)
	}
	out = propose(bound, "api.example.com")
	if fit := fitOf(out); out["ready_to_sign"] != true || fit["within_authorization"] != true || fit["machine_checked"] != true || strings.Contains(out["message"].(string), "not machine-checked") {
		t.Errorf("propose inside = %v", out)
	}
	if got, _, _ := call(bound, mcp.ToolGetRoE, nil); fitOf(got)["within_authorization"] != true {
		t.Errorf("get_roe fit = %v", got)
	}

	bound, _, _ = start(plain, hosts("app.other.test"))
	out = propose(bound, "app.other.test")
	if fit := fitOf(out); out["ready_to_sign"] != true || fit["machine_checked"] != false || !strings.Contains(out["message"].(string), "has no structured scope") {
		t.Errorf("propose under an unscoped authorization = %v", out)
	}
	bound, _, _ = start(0, hosts("app.example.com"))
	if got, _, _ := call(bound, mcp.ToolGetRoE, nil); !strings.Contains(got["message"].(string), "No client authorization is attached") {
		t.Errorf("get_roe with no authorization = %v", got)
	}
}
