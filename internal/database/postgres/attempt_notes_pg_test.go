package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// A note is kept on one of the engagement's own attempts, oldest first.
func TestAttemptNotes(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRoEFixture(t)
	eng := f.start(t, "notes", EngagementInProgress)
	other := f.start(t, "notes-other", EngagementInProgress)
	attempts := NewExploitAttempts(f.pool)
	att, err := attempts.Record(ctx, RecordAttemptInput{EngagementID: eng.ID, TargetAsset: "a", Technique: "t",
		Mode: AttemptModeExecuted, Outcome: OutcomeRefused, FailureCause: "policy"})
	if err != nil {
		t.Fatal(err)
	}
	notes := NewAttemptNotes(f.pool)
	first, err := notes.Add(ctx, eng.ID, att.ID, "  the WAF answered 403 to every payload  ", "k-1")
	if err != nil || first.Note != "the WAF answered 403 to every payload" || first.AgentID != "k-1" {
		t.Fatalf("add = %+v, %v", first, err)
	}
	if _, err := notes.Add(ctx, eng.ID, att.ID, "try the encoded form next", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := notes.Add(ctx, other.ID, att.ID, "not mine", ""); !errors.Is(err, ErrAttemptNotInEngagement) {
		t.Errorf("another engagement's attempt = %v", err)
	}
	for name, note := range map[string]string{"empty": "   ", "too long": strings.Repeat("x", maxAttemptNote+1)} {
		if _, err := notes.Add(ctx, eng.ID, att.ID, note, ""); err == nil {
			t.Errorf("%s note taken", name)
		}
	}
	got, err := notes.ForAttempt(ctx, att.ID)
	if err != nil || len(got) != 2 || got[0].ID != first.ID || got[1].Note != "try the encoded form next" {
		t.Errorf("notes = %+v, %v", got, err)
	}
	if got, err := notes.ForAttempt(ctx, att.ID+100); err != nil || got == nil || len(got) != 0 {
		t.Errorf("an attempt with no notes = %v, %v", got, err)
	}
	if after, _ := attempts.Get(ctx, att.ID); after.FailureCause != "policy" {
		t.Errorf("a note changed the cause: %q", after.FailureCause)
	}

	var none *AttemptNotes
	if _, err := none.Add(ctx, 1, 1, "x", ""); err == nil {
		t.Error("a nil store added")
	}
	if _, err := none.ForAttempt(ctx, 1); err == nil {
		t.Error("a nil store listed")
	}
	if NewAttemptNotes(nil) != nil {
		t.Error("a store without a pool")
	}
	f.pool.Close()
	if _, err := notes.Add(ctx, eng.ID, att.ID, "x", ""); err == nil || errors.Is(err, ErrAttemptNotInEngagement) {
		t.Errorf("a closed database = %v", err)
	}
	if _, err := notes.ForAttempt(ctx, att.ID); err == nil {
		t.Error("a closed database listed")
	}
}
