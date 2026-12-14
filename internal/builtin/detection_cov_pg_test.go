package builtin

import (
	"context"
	"strings"
	"testing"

	"go.uber.org/zap"

	"tester-harness/internal/detection"
	"tester-harness/internal/mcp"
)

func TestAdjudicateAttemptRequiresStoreAndSource(t *testing.T) {
	t.Parallel()
	f := newAdjudicationFixture(t)
	att, err := f.attempts.Get(f.ctx, f.attempt(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := adjudicateAttempt(f.ctx, nil, f.observations, detection.Manual{}, att, "op"); err == nil || !strings.Contains(err.Error(), "no store") {
		t.Errorf("nil store err = %v", err)
	}
	if _, err := adjudicateAttempt(f.ctx, f.results, nil, detection.Manual{}, att, "op"); err == nil || !strings.Contains(err.Error(), "no observations store") {
		t.Errorf("nil observations err = %v", err)
	}
	if _, err := adjudicateAttempt(f.ctx, f.results, f.observations, nil, att, "op"); err == nil || !strings.Contains(err.Error(), "no source") {
		t.Errorf("nil source err = %v", err)
	}
}

func TestAdjudicateToolGuards(t *testing.T) {
	t.Parallel()
	f := newAdjudicationFixture(t)
	srv := f.server(nil)
	call := func(srv *mcp.Server, args map[string]any) string {
		t.Helper()
		res, _, err := srv.CallTool(context.Background(), mcp.ToolAdjudicateAttempt, args)
		if err != nil {
			t.Fatal(err)
		}
		if !res.IsError {
			t.Fatalf("expected an error result, got %q", res.Content[0].Text)
		}
		return res.Content[0].Text
	}
	if msg := call(srv, map[string]any{}); !strings.Contains(msg, "attempt_id") {
		t.Errorf("missing attempt_id = %q", msg)
	}
	if msg := call(srv, map[string]any{"attempt_id": float64(-3)}); !strings.Contains(msg, "attempt_id") {
		t.Errorf("negative attempt_id = %q", msg)
	}
	if msg := call(srv, map[string]any{"attempt_id": float64(f.attempt(t)), "source": "carrier-pigeon"}); !strings.Contains(msg, "Unknown `source`") {
		t.Errorf("unknown source = %q", msg)
	}

	bare := mcp.NewServer(zap.NewNop())
	registerDetectionTools(detectionDeps{server: bare})
	if msg := call(bare, map[string]any{"attempt_id": 1}); !strings.Contains(msg, "requires Postgres") {
		t.Errorf("no stores = %q", msg)
	}
	registerDetectionTools(detectionDeps{}) // nil server is a no-op
}
