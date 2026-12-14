package sandbox

import (
	"context"
	"testing"
)

func TestRoERef(t *testing.T) {
	roe, signoff := int64(3), int64(9)
	if got := RoERefOf(&roe, &signoff); got != (RoERef{RoEID: 3, SignoffID: 9}) {
		t.Errorf("RoERefOf = %+v", got)
	}
	if got := RoERefOf(&roe, nil); got != (RoERef{RoEID: 3}) {
		t.Errorf("RoERefOf(attested) = %+v", got)
	}
	if got := RoERefOf(nil, nil); got != (RoERef{}) {
		t.Errorf("RoERefOf(none) = %+v", got)
	}

	if got := RoEFromContext(context.Background()); got != (RoERef{}) {
		t.Errorf("no binder: %+v", got)
	}
	b := NewBinding()
	b.SetRoE(RoERef{RoEID: 1})
	if got := RoEFromContext(WithBinder(context.Background(), b)); got != (RoERef{}) {
		t.Errorf("an unbound binding named RoE %+v", got)
	}

	ref := RoERef{RoEID: 4, SignoffID: 8}
	ctx, err := BindEngagement(context.Background(), 5, "tid", "app.example.com", nil, EngagementState{RoE: ref})
	if err != nil {
		t.Fatal(err)
	}
	if got := RoEFromContext(ctx); got != ref {
		t.Errorf("BindEngagement RoE = %+v, want %+v", got, ref)
	}
	bound := BinderFromContext(ctx)
	bound.Unbind()
	if got := bound.RoE(); got != (RoERef{}) {
		t.Errorf("Unbind kept RoE %+v", got)
	}
}
