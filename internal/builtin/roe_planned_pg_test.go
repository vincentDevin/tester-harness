package builtin

import (
	"context"
	"slices"
	"strings"
	"testing"

	"go.uber.org/zap"

	"tester-harness/internal/config"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/execgate"
	"tester-harness/internal/mcp"
	"tester-harness/internal/osint"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/testkit/pgtest"
)

func TestStartEngagementPlannedUnderRequireRoE(t *testing.T) {
	t.Parallel()
	dsn := pgtest.Acquire(t)
	ctx := context.Background()
	pool, err := pgdb.New(ctx, dsn, zap.NewNop())
	if err != nil {
		t.Fatalf("postgres.New: %v", err)
	}
	t.Cleanup(pool.Close)

	for _, requireRoE := range []bool{true, false} {
		srv := mcp.NewServer(zap.NewNop())
		registerEngagementTools(srv, nil, pool, nil, nil, nil, false, requireRoE, execgate.OperatorApproval{}, nil, zap.NewNop())
		b := sandbox.NewBinding()
		res, _, err := srv.CallTool(sandbox.WithBinder(ctx, b), mcp.ToolStartEngagement,
			map[string]any{"name": "roe planned", "target": "planned.example", "scope": map[string]any{"hostnames": []any{"planned.example"}}})
		if err != nil || res.IsError {
			t.Fatalf("start_engagement: %v %+v", err, res)
		}
		var started map[string]any
		mustJSONInto(t, res.Content[0].Text, &started)
		wantStatus := map[bool]string{true: pgdb.EngagementPlanned, false: pgdb.EngagementInProgress}[requireRoE]
		if started["status"] != wantStatus || b.Planned() != requireRoE {
			t.Errorf("REQUIRE_ROE=%v: status %v, binding planned %v", requireRoE, started["status"], b.Planned())
		}
		if mentions := strings.Contains(started["message"].(string), "The engagement is planned"); mentions != requireRoE {
			t.Errorf("REQUIRE_ROE=%v: message %q", requireRoE, started["message"])
		}
	}
}

func TestForcedApprovalKeepsPlanned(t *testing.T) {
	b := sandbox.NewBinding()
	sandbox.BindTo(b, 7, "", "app.example.com", sandbox.EngagementState{Planned: true})
	ctx := withForcedApproval(sandbox.WithBinder(context.Background(), b), 7, "", "app.example.com", sandbox.Scope{})
	if !sandbox.PlannedFromContext(ctx) {
		t.Fatal("run_exploit's binding dropped the planned state, so exploits would run before sign-off")
	}
	sc, _ := sandbox.ScopeFromContext(ctx)
	if sc.RequireApproval == nil || !sc.RequireApproval.HighRisk {
		t.Error("forced approval is missing")
	}
}

// TestPassiveToolsMatchPassiveSweep keeps the tools allowed before sign-off
// identical to the OSINT sweep's passive-only set.
func TestPassiveToolsMatchPassiveSweep(t *testing.T) {
	tools, _, err := config.LoadToolsFromDir("../../tools")
	if err != nil {
		t.Fatal(err)
	}
	var passive []string
	for _, tool := range tools {
		if tool.Passive {
			passive = append(passive, tool.Name)
			if !tool.ReachesTargets() {
				t.Errorf("%s is passive and touches_target: false; passive tools still need an engagement", tool.Name)
			}
		}
	}
	want := slices.Clone(osint.PassiveOnlyTools)
	slices.Sort(passive)
	slices.Sort(want)
	if !slices.Equal(passive, want) {
		t.Errorf("passive tools = %v, want the sweep's passive-only set %v", passive, want)
	}
}
