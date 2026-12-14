package builtin

import (
	"context"
	"strings"
	"testing"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/mcp"
	"tester-harness/internal/roe"
	"tester-harness/internal/roe/preset"
	"tester-harness/internal/sandbox"
)

func TestRoEToolsRefusals(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	srv := mcp.NewServer(zap.NewNop())
	registerRoETools(srv, nil, nil, zap.NewNop())
	for _, tool := range []string{mcp.ToolProposeRoE, mcp.ToolGetRoE} {
		if text, isErr := covACall(t, srv, ctx, tool, map[string]any{"document": map[string]any{}}); !isErr || !strings.Contains(text, "Postgres") {
			t.Errorf("%s without a store = %v %q", tool, isErr, text)
		}
	}

	pool := covAPool(t)
	srv = mcp.NewServer(zap.NewNop())
	bus := &covABus{}
	registerRoETools(srv, pgdb.NewRoEs(pool), bus, zap.NewNop())
	bound, eng := covABound(t, pool, "roe", "roe.example.com", `{}`)

	if text, isErr := covACall(t, srv, bound, mcp.ToolProposeRoE, map[string]any{}); !isErr || !strings.Contains(text, "document must be an object") {
		t.Errorf("propose without a document = %v %q", isErr, text)
	}
	long := strings.Repeat("x", roe.MaxNarrative+1)
	if text, isErr := covACall(t, srv, bound, mcp.ToolProposeRoE, map[string]any{"document": map[string]any{}, "narrative": long}); !isErr || !strings.Contains(text, "Draft not saved") {
		t.Errorf("oversized narrative = %v %q", isErr, text)
	}

	// An empty draft saves but names no targets, so it cannot be signed yet.
	out := covAOK(t, srv, bound, mcp.ToolProposeRoE, map[string]any{"document": map[string]any{}})
	if out["ready_to_sign"] != false || !strings.Contains(out["message"].(string), "cannot be signed yet") {
		t.Errorf("empty draft = %v", out)
	}
	evs := bus.ofType(events.TypeRoEDrafted)
	if len(evs) != 1 || evs[0].EngagementID != eng.ID || evs[0].Source != events.SourceAgent || evs[0].Payload["drafted_by"] != "agent" {
		t.Errorf("roe_drafted events = %+v", evs)
	}

	// A running, unplanned engagement with no signed RoE says so plainly.
	got := covAOK(t, srv, bound, mcp.ToolGetRoE, nil)
	if got["planned"] != false || got["current"] != nil || got["draft"] == nil ||
		!strings.Contains(got["message"].(string), "No Rules of Engagement are signed for this engagement.") {
		t.Errorf("get_roe = %v", got)
	}

	// A finished engagement refuses new drafts.
	if _, err := covAEngagements(pool).Finish(ctx, eng.ID, "complete", nil); err != nil {
		t.Fatal(err)
	}
	if text, isErr := covACall(t, srv, bound, mcp.ToolProposeRoE, map[string]any{"document": map[string]any{}}); !isErr || !strings.Contains(text, "Draft not saved") {
		t.Errorf("draft after finish = %v %q", isErr, text)
	}
}

func TestRoEToolsStoreFailure(t *testing.T) {
	t.Parallel()
	pool, err := pgdb.New(context.Background(), covADSN(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	pool.Close()
	srv := mcp.NewServer(zap.NewNop())
	registerRoETools(srv, pgdb.NewRoEs(pool), nil, zap.NewNop())
	bound, err := sandbox.BindEngagement(context.Background(), 1, "", "roe.example.com", nil, sandbox.EngagementState{})
	if err != nil {
		t.Fatal(err)
	}
	if text, isErr := covACall(t, srv, bound, mcp.ToolProposeRoE, map[string]any{"document": map[string]any{}}); !isErr || !strings.Contains(text, "RoE store failed") {
		t.Errorf("propose on a failing store = %v %q", isErr, text)
	}
	if text, isErr := covACall(t, srv, bound, mcp.ToolGetRoE, nil); !isErr || !strings.Contains(text, "RoE store failed") {
		t.Errorf("get on a failing store = %v %q", isErr, text)
	}
}

func TestProposeRoEFromPreset(t *testing.T) {
	t.Parallel()
	pool := covAPool(t)
	srv := mcp.NewServer(zap.NewNop())
	roes := pgdb.NewRoEs(pool)
	registerRoETools(srv, roes, nil, zap.NewNop())
	bound, eng := covABound(t, pool, "preset", "preset.example.com", `{}`)

	if text, isErr := covACall(t, srv, bound, mcp.ToolProposeRoE, map[string]any{"preset": "nope"}); !isErr || !strings.Contains(text, "unknown preset") {
		t.Errorf("unknown preset = %v %q", isErr, text)
	}
	out := covAOK(t, srv, bound, mcp.ToolProposeRoE, map[string]any{
		"preset":   preset.DetectionValidation,
		"document": map[string]any{"scope": map[string]any{"hostnames": []any{"preset.example.com"}}},
	})
	if out["ready_to_sign"] != true {
		t.Fatalf("preset with a scope = %v, want ready to sign", out)
	}
	draft, err := roes.Draft(context.Background(), eng.ID)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := roe.Parse(draft.Document)
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Tools) == 0 || len(doc.Scope) == 0 || doc.DeviationPolicy().Mode(roe.DeviationExploit) != roe.DeviationDeny {
		t.Errorf("seeded draft = %+v, want the preset's rules plus the scope", doc)
	}
}
