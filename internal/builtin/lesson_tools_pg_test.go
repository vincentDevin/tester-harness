package builtin

import (
	"context"
	"encoding/json"
	"testing"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/mcp"
	"tester-harness/internal/testkit/pgtest"
)

// TestListLessonCandidatesTool pins the read-only lesson view: it lists the
// stored lessons with the deployment's learning flag and filters by status.
func TestListLessonCandidatesTool(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	t.Cleanup(pool.Close)
	lessons := pgdb.NewLessons(pool, true)
	srv := mcp.NewServer(zap.NewNop())
	registerLessonTools(srv, lessons)

	res, _, err := srv.CallTool(ctx, mcp.ToolListLessonCandidates, map[string]any{
		"status": pgdb.LessonCandidate, "surface": "catalogue_profile", "limit": 5,
	})
	if err != nil || res.IsError {
		t.Fatalf("list: %v %+v", err, res)
	}
	var out struct {
		Lessons         []pgdb.Lesson `json:"lessons"`
		Count           int           `json:"count"`
		LearningEnabled bool          `json:"learning_enabled"`
	}
	if err := json.Unmarshal([]byte(res.Content[0].Text), &out); err != nil {
		t.Fatalf("parse %q: %v", res.Content[0].Text, err)
	}
	if out.Count != 0 || len(out.Lessons) != 0 {
		t.Errorf("lessons = %+v, want none", out.Lessons)
	}
	if !out.LearningEnabled {
		t.Error("learning_enabled = false, want the store's flag")
	}

	// A nil server or store is a no-op registration.
	registerLessonTools(nil, lessons)
	registerLessonTools(srv, nil)
}
