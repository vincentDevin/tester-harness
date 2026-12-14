package builtin

import (
	"context"
	"strings"
	"testing"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/mcp"
	"tester-harness/internal/redact"
)

func TestAnnotateAttempt(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool := covAPool(t)
	notes := pgdb.NewAttemptNotes(pool)
	srv := mcp.NewServer(zap.NewNop())
	registerAttemptNoteTool(srv, notes, redact.New(nil), zap.NewNop())

	if text, isErr := covACall(t, srv, ctx, mcp.ToolAnnotateAttempt, map[string]any{"attempt_id": 1.0, "note": "x"}); !isErr || !strings.Contains(text, "No active engagement") {
		t.Errorf("unbound = %v %q", isErr, text)
	}
	bound, eng := covABound(t, pool, "annotate", "shop.example.com", `{}`)
	_, other := covABound(t, pool, "annotate-other", "shop.example.com", `{}`)
	att, err := pgdb.NewExploitAttempts(pool).Record(ctx, pgdb.RecordAttemptInput{EngagementID: other.ID, TargetAsset: "a",
		Technique: "t", Mode: pgdb.AttemptModeExecuted, Outcome: pgdb.OutcomeRefused, FailureCause: "policy"})
	if err != nil {
		t.Fatal(err)
	}
	mine, err := pgdb.NewExploitAttempts(pool).Record(ctx, pgdb.RecordAttemptInput{EngagementID: eng.ID, TargetAsset: "a",
		Technique: "t", Mode: pgdb.AttemptModeExecuted, Outcome: pgdb.OutcomeRefused, FailureCause: "policy"})
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		args map[string]any
		want string
	}{
		"no id":         {map[string]any{"note": "x"}, "attempt_id must be"},
		"a fraction":    {map[string]any{"attempt_id": 1.5, "note": "x"}, "attempt_id must be"},
		"another's":     {map[string]any{"attempt_id": float64(att.ID), "note": "x"}, "is not one of this engagement's"},
		"an empty note": {map[string]any{"attempt_id": float64(mine.ID), "note": " "}, "Could not record the note"},
	} {
		if text, isErr := covACall(t, srv, bound, mcp.ToolAnnotateAttempt, c.args); !isErr || !strings.Contains(text, c.want) {
			t.Errorf("%s = %v %q", name, isErr, text)
		}
	}
	text, isErr := covACall(t, srv, bound, mcp.ToolAnnotateAttempt, map[string]any{"attempt_id": float64(mine.ID),
		"note": "blocked by a WAF; the token was Bearer abcdefghijklmnopqrstuvwxyz0123456789"})
	if isErr || !strings.Contains(text, "recorded cause is unchanged") {
		t.Fatalf("annotate = %v %q", isErr, text)
	}
	got, err := notes.ForAttempt(ctx, mine.ID)
	if err != nil || len(got) != 1 || strings.Contains(got[0].Note, "abcdefghijklmnopqrstuvwxyz0123456789") {
		t.Errorf("stored note = %+v, %v (credentials must be masked)", got, err)
	}

	bare := mcp.NewServer(zap.NewNop())
	registerAttemptNoteTool(bare, nil, nil, zap.NewNop())
	if text, isErr := covACall(t, bare, bound, mcp.ToolAnnotateAttempt, map[string]any{"attempt_id": 1.0, "note": "x"}); !isErr || !strings.Contains(text, "need the database") {
		t.Errorf("without a store = %v %q", isErr, text)
	}
}
