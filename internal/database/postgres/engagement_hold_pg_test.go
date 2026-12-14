package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestEngagementHoldReleaseAbort(t *testing.T) {
	t.Parallel()
	f := newRoEFixture(t)
	ctx := context.Background()
	eng := f.start(t, "hold", EngagementInProgress)

	held, err := f.engs.Hold(ctx, eng.ID, " client asked to pause ", " alice ", nil)
	if err != nil || held.HeldAt == nil || held.HoldReason != "client asked to pause" || held.HeldBy != "alice" || held.Status != EngagementInProgress {
		t.Fatalf("Hold = %+v, %v", held, err)
	}
	if _, err := f.engs.Hold(ctx, eng.ID, "again", "bob", nil); !errors.Is(err, ErrEngagementHeld) {
		t.Errorf("second hold = %v, want ErrEngagementHeld", err)
	}
	released, err := f.engs.Release(ctx, eng.ID, nil)
	if err != nil || released.HeldAt != nil || released.HoldReason != "" || released.HeldBy != "" {
		t.Fatalf("Release = %+v, %v", released, err)
	}
	if _, err := f.engs.Release(ctx, eng.ID, nil); !errors.Is(err, ErrEngagementNotHeld) {
		t.Errorf("second release = %v, want ErrEngagementNotHeld", err)
	}

	if _, err := f.engs.Hold(ctx, eng.ID, "pause", "alice", nil); err != nil {
		t.Fatal(err)
	}
	aborted, _, err := f.engs.Abort(ctx, eng.ID, "out of scope traffic seen", "alice", nil)
	if err != nil || aborted.Status != EngagementAborted || aborted.FinishedAt == nil || aborted.HeldAt != nil ||
		!strings.Contains(aborted.Notes, "Aborted by alice: out of scope traffic seen") {
		t.Fatalf("Abort = %+v, %v", aborted, err)
	}
	for name, err := range map[string]error{
		"abort again":   func() error { _, _, err := f.engs.Abort(ctx, eng.ID, "", "bob", nil); return err }(),
		"hold finished": func() error { _, err := f.engs.Hold(ctx, eng.ID, "", "bob", nil); return err }(),
		"release":       func() error { _, err := f.engs.Release(ctx, eng.ID, nil); return err }(),
		"finish":        func() error { _, err := f.engs.Finish(ctx, eng.ID, "complete", nil); return err }(),
	} {
		if !errors.Is(err, ErrEngagementFinished) {
			t.Errorf("%s on an aborted engagement = %v, want ErrEngagementFinished", name, err)
		}
	}
	if _, err := f.engs.Hold(ctx, 999999, "", "", nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("hold unknown = %v, want ErrNotFound", err)
	}
	planned := f.start(t, "hold-planned", EngagementPlanned)
	if out, err := f.engs.Hold(ctx, planned.ID, "", "alice", nil); err != nil || out.HeldAt == nil {
		t.Errorf("hold a planned engagement = %+v, %v", out, err)
	}
	var nilStore *Engagements
	if _, err := nilStore.Hold(ctx, 1, "", "", nil); err == nil {
		t.Error("nil store held")
	}
}
