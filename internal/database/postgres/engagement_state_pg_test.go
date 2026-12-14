package postgres

import (
	"context"
	"testing"

	"tester-harness/internal/sandbox"
)

func TestEngagementBindState(t *testing.T) {
	t.Parallel()
	f := newSignoffFixture(t, "bind-state")
	ctx := context.Background()
	if st := f.eng.BindState(); !st.Planned || st.Held || st.RoE != (sandbox.RoERef{}) {
		t.Errorf("planned engagement state = %+v", st)
	}
	out, err := f.submit(mustSign(t, f.priv, f.prepare(t).Statement))
	if err != nil {
		t.Fatal(err)
	}
	f.exec(t, `UPDATE harness.engagements SET held_at = now(), hold_reason = 'pause', held_by = 'alice' WHERE id = $1`, f.eng.ID)
	e, err := f.engs.Get(ctx, f.eng.ID)
	if err != nil || e.HeldAt == nil || e.HoldReason != "pause" || e.HeldBy != "alice" {
		t.Fatalf("held engagement = %+v, %v", e, err)
	}
	want := sandbox.EngagementState{Held: true, HoldReason: "pause", RoE: sandbox.RoERef{RoEID: out.RoE.ID, SignoffID: out.Signoff.ID}}
	if st := e.BindState(); st.Planned || st.Held != want.Held || st.HoldReason != want.HoldReason || st.RoE != want.RoE {
		t.Errorf("BindState = %+v, want %+v", st, want)
	}
}
