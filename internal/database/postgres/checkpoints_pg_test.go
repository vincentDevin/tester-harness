package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestCheckpointsStore(t *testing.T) {
	t.Parallel()
	f := newRoEFixture(t)
	ctx := context.Background()
	store := NewCheckpoints(f.pool)
	eng := f.start(t, "checkpoints", EngagementInProgress)
	other := f.start(t, "other", EngagementInProgress)

	q, err := store.Open(ctx, OpenCheckpointInput{EngagementID: eng.ID, Title: " Scope? ", Question: "Is staging in scope?", Options: []string{"yes", "no"}})
	if err != nil || q.Kind != CheckpointQuestion || q.Title != "Scope?" || q.Status != CheckpointOpen || len(q.Options) != 2 || q.Blocking {
		t.Fatalf("question = %+v, %v", q, err)
	}
	cp, err := store.Open(ctx, OpenCheckpointInput{EngagementID: eng.ID, ConnID: "conn-1", Blocking: true, Title: "Next step",
		Question: "Pivot to the database?", Context: map[string]any{"findings": 3}})
	if err != nil || cp.Kind != CheckpointKind || cp.Context["findings"] != float64(3) || cp.ConnID != "conn-1" {
		t.Fatalf("checkpoint = %+v, %v", cp, err)
	}
	for name, in := range map[string]OpenCheckpointInput{
		"no title":         {EngagementID: eng.ID, Question: "q"},
		"no question":      {EngagementID: eng.ID, Title: "t"},
		"too long":         {EngagementID: eng.ID, Title: "t", Question: strings.Repeat("x", MaxCheckpointText)},
		"too many options": {EngagementID: eng.ID, Title: "t", Question: "q", Options: make([]string, MaxCheckpointOptions+1)},
		"huge context":     {EngagementID: eng.ID, Title: "t", Question: "q", Context: map[string]any{"x": strings.Repeat("y", MaxCheckpointContext)}},
		"bad context":      {EngagementID: eng.ID, Title: "t", Question: "q", Context: map[string]any{"x": make(chan int)}},
	} {
		if _, err := store.Open(ctx, in); err == nil {
			t.Errorf("%s: opened", name)
		}
	}

	// A blocking checkpoint holds the engagement in its bound state.
	got, err := f.engs.Get(ctx, eng.ID)
	if st := got.BindState(); err != nil || got.BlockingCheckpointID == nil || *got.BlockingCheckpointID != cp.ID || !st.Held ||
		!strings.Contains(st.HoldReason, "checkpoint #") {
		t.Fatalf("engagement with a blocking checkpoint = %+v / %+v, %v", got.BlockingCheckpointID, st, err)
	}
	if _, err := f.engs.Hold(ctx, eng.ID, "client call", "alice", nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.engs.Get(ctx, eng.ID); !strings.HasPrefix(got.BindState().HoldReason, "client call; and waiting") {
		t.Errorf("operator hold and checkpoint = %q", got.BindState().HoldReason)
	}
	if _, err := f.engs.Release(ctx, eng.ID, nil); err != nil {
		t.Fatal(err)
	}

	if list, err := store.List(ctx, eng.ID, CheckpointOpen, 0); err != nil || len(list) != 2 || list[0].ID != cp.ID {
		t.Errorf("open list = %+v, %v", list, err)
	}
	if _, err := store.Withdraw(ctx, cp.ID, other.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("withdraw from another engagement = %v", err)
	}
	w, err := store.Withdraw(ctx, cp.ID, eng.ID)
	if err != nil || w.Status != CheckpointWithdrawn || w.AnsweredAt == nil {
		t.Fatalf("withdraw = %+v, %v", w, err)
	}
	if _, err := store.Withdraw(ctx, cp.ID, eng.ID); !errors.Is(err, ErrCheckpointClosed) {
		t.Errorf("withdraw twice = %v", err)
	}
	if got, _ := f.engs.Get(ctx, eng.ID); got.BindState().Held || got.BlockingCheckpointID != nil {
		t.Error("a withdrawn checkpoint still holds the engagement")
	}
	if list, _ := store.List(ctx, 0, CheckpointWithdrawn, 10); len(list) != 1 {
		t.Errorf("withdrawn list = %+v", list)
	}
	if _, err := store.Get(ctx, 1<<40); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown checkpoint = %v", err)
	}
	if _, err := store.Withdraw(ctx, 1<<40, eng.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("withdraw unknown = %v", err)
	}
	if _, err := f.pool.Exec(ctx, `UPDATE harness.operator_checkpoints SET context = '"x"' WHERE id = $1`, q.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(ctx, q.ID); err == nil {
		t.Error("an unreadable stored context was returned")
	}

	var none *Checkpoints
	if NewCheckpoints(nil) != nil {
		t.Error("NewCheckpoints(nil)")
	}
	for _, err := range []error{
		func() error { _, err := none.Open(ctx, OpenCheckpointInput{}); return err }(),
		func() error { _, err := none.Get(ctx, 1); return err }(),
		func() error { _, err := none.List(ctx, 0, "", 0); return err }(),
		func() error { _, err := none.Withdraw(ctx, 1, 1); return err }(),
	} {
		if err == nil {
			t.Error("nil store succeeded")
		}
	}
}

func TestCheckpointAnswer(t *testing.T) {
	t.Parallel()
	f := newRoEFixture(t)
	ctx := context.Background()
	store := NewCheckpoints(f.pool)
	eng := f.start(t, "answers", EngagementInProgress)
	c, err := store.Open(ctx, OpenCheckpointInput{EngagementID: eng.ID, Blocking: true, Title: "Pivot", Question: "Go deeper?", Options: []string{"yes", "no"}})
	if err != nil {
		t.Fatal(err)
	}
	for name, in := range map[string]AnswerCheckpointInput{
		"nobody":        {ID: c.ID, Answer: "yes"},
		"nothing said":  {ID: c.ID, AnsweredBy: "alice"},
		"not an option": {ID: c.ID, Choice: "maybe", AnsweredBy: "alice"},
		"far too long":  {ID: c.ID, Answer: strings.Repeat("x", MaxCheckpointText+1), AnsweredBy: "alice"},
	} {
		if _, err := store.Answer(ctx, in); !errors.Is(err, ErrInvalidAnswer) {
			t.Errorf("%s: %v, want ErrInvalidAnswer", name, err)
		}
	}
	got, err := store.Answer(ctx, AnswerCheckpointInput{ID: c.ID, Choice: "no", Answer: " stay on the web tier ", AnsweredBy: " alice "})
	if err != nil || got.Status != CheckpointAnswered || got.AnswerChoice != "no" || got.Answer != "stay on the web tier" ||
		got.AnsweredBy != "alice" || got.AnsweredAt == nil {
		t.Fatalf("answer = %+v, %v", got, err)
	}
	if e, _ := f.engs.Get(ctx, eng.ID); e.BindState().Held {
		t.Error("an answered blocking checkpoint still holds the engagement")
	}
	if _, err := store.Answer(ctx, AnswerCheckpointInput{ID: c.ID, Answer: "again", AnsweredBy: "bob"}); !errors.Is(err, ErrCheckpointClosed) {
		t.Errorf("answer twice = %v", err)
	}
	if _, err := store.Answer(ctx, AnswerCheckpointInput{ID: 1 << 40, Answer: "x", AnsweredBy: "bob"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("answer unknown = %v", err)
	}
	var none *Checkpoints
	if _, err := none.Answer(ctx, AnswerCheckpointInput{}); err == nil {
		t.Error("nil store Answer")
	}
}
