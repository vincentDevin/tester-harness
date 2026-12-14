package postgres

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestCheckpointSignedAnswer(t *testing.T) {
	t.Parallel()
	f := newSignoffFixture(t, "checkpoint-sign")
	ctx := context.Background()
	store := NewCheckpoints(f.pool)
	c, err := store.Open(ctx, OpenCheckpointInput{EngagementID: f.eng.ID, Blocking: true, Title: "Pivot", Question: "Go deeper?",
		Context: map[string]any{"findings": 2}, Options: []string{"yes", "no"}})
	if err != nil {
		t.Fatal(err)
	}
	prepare := func(answer, choice string) PreparedSignoff {
		t.Helper()
		p, err := store.PrepareAnswer(ctx, PrepareAnswerInput{ID: c.ID, Operator: "alice", KeyID: f.keyID, Answer: answer, Choice: choice})
		if err != nil {
			t.Fatalf("PrepareAnswer: %v", err)
		}
		return p
	}
	p := prepare("stay on the web tier", "no")
	if p.Statement.Kind != SignoffKindCheckpoint || p.Statement.EngagementID != f.eng.ID || !strings.Contains(p.Summary, "checkpoint #") ||
		!strings.Contains(string(p.Canonical), `"choice":"no"`) {
		t.Fatalf("prepared = %+v / %s", p.Statement, p.Canonical)
	}
	env := mustSign(t, f.priv, p.Statement)
	if _, err := store.AnswerSigned(ctx, c.ID, "go deeper", "no", env, time.Time{}, nil); !errors.Is(err, ErrSignoffStale) {
		t.Errorf("an answer other than the signed one = %v", err)
	}
	got, err := store.AnswerSigned(ctx, c.ID, "stay on the web tier", "no", env, time.Time{}, nil)
	if err != nil || got.Status != CheckpointAnswered || got.AnsweredBy != "alice" || got.SignoffID == nil {
		t.Fatalf("signed answer = %+v, %v", got, err)
	}
	s := NewSignoffs(f.pool)
	if v := verifyOK(t, s, *got.SignoffID); !v.Valid || v.Kind != SignoffKindCheckpoint {
		t.Fatalf("replay = %+v", v)
	}
	if _, err := store.AnswerSigned(ctx, c.ID, "x", "", env, time.Time{}, nil); !errors.Is(err, ErrCheckpointClosed) {
		t.Errorf("answer twice = %v", err)
	}
	if _, err := store.PrepareAnswer(ctx, PrepareAnswerInput{ID: c.ID, Operator: "alice", KeyID: f.keyID, Answer: "x"}); !errors.Is(err, ErrCheckpointClosed) {
		t.Errorf("prepare a closed checkpoint = %v", err)
	}

	// Rewriting the stored answer or snapshot shows in the replay.
	f.exec(t, `UPDATE harness.operator_checkpoints SET answer = 'go deeper' WHERE id = $1`, c.ID)
	if v := verifyOK(t, s, *got.SignoffID); !slices.Equal(v.Failed(), []string{CheckSubject}) || !strings.Contains(v.Checks[5].Detail, "answer_sha256") {
		t.Errorf("after rewriting the answer: %v %q", v.Failed(), v.Checks[5].Detail)
	}
	f.exec(t, `UPDATE harness.operator_checkpoints SET answer = 'stay on the web tier', question = 'Stop?' WHERE id = $1`, c.ID)
	if v := verifyOK(t, s, *got.SignoffID); !slices.Equal(v.Failed(), []string{CheckSubject}) {
		t.Errorf("after rewriting the question: %v", v.Failed())
	}
	f.exec(t, `UPDATE harness.operator_checkpoints SET signoff_id = NULL WHERE id = $1`, c.ID)
	if v := verifyOK(t, s, *got.SignoffID); !slices.Equal(v.Failed(), []string{CheckSubject}) {
		t.Errorf("after unlinking: %v", v.Failed())
	}

	if _, err := store.PrepareAnswer(ctx, PrepareAnswerInput{ID: 1 << 40, Operator: "alice", KeyID: f.keyID}); !errors.Is(err, ErrNotFound) {
		t.Errorf("prepare unknown = %v", err)
	}
	if _, err := store.AnswerSigned(ctx, 1<<40, "x", "", env, time.Time{}, nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("answer unknown = %v", err)
	}
	other, _ := store.Open(ctx, OpenCheckpointInput{EngagementID: f.eng.ID, Title: "t", Question: "q"})
	if _, err := store.PrepareAnswer(ctx, PrepareAnswerInput{ID: other.ID, Operator: "bob", KeyID: f.keyID}); !errors.Is(err, ErrSignoffRefused) {
		t.Errorf("prepare as an unknown operator = %v", err)
	}
	var none *Checkpoints
	if _, err := none.PrepareAnswer(ctx, PrepareAnswerInput{}); err == nil {
		t.Error("nil PrepareAnswer")
	}
	if _, err := none.AnswerSigned(ctx, 1, "", "", env, time.Time{}, nil); err == nil {
		t.Error("nil AnswerSigned")
	}
}
