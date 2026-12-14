package sandbox

import (
	"context"
	"testing"
)

func TestBindToHold(t *testing.T) {
	b := NewBinding()
	if held, _ := b.Hold(); held {
		t.Fatal("an unbound binding is held")
	}
	b.SetHold(true, "pause")
	if held, _ := b.Hold(); held {
		t.Error("a hold on an unbound binding counts")
	}
	BindTo(b, 7, "tid", "app.example.com", EngagementState{Held: true, HoldReason: "client asked to pause", RoE: RoERef{RoEID: 2}})
	if held, why := b.Hold(); !held || why != "client asked to pause" || b.RoE().RoEID != 2 {
		t.Errorf("held binding = %v %q %+v", held, why, b.RoE())
	}
	ctx := WithBinder(context.Background(), b)
	if held, why := HeldFromContext(ctx); !held || why != "client asked to pause" {
		t.Errorf("HeldFromContext = %v %q", held, why)
	}
	BindTo(b, 7, "tid", "app.example.com", EngagementState{})
	if held, why := b.Hold(); held || why != "" {
		t.Errorf("released binding = %v %q", held, why)
	}
	BindTo(b, 7, "tid", "app.example.com", EngagementState{Held: true})
	b.Unbind()
	if held, _ := b.Hold(); held {
		t.Error("Unbind kept the hold")
	}
	if held, _ := HeldFromContext(context.Background()); held {
		t.Error("no binder is held")
	}
	ctx, err := BindEngagement(context.Background(), 9, "", "x", []byte(`{"hostnames":["x"]}`), EngagementState{Held: true, Scope: Scope{Hostnames: []string{"ignored"}}})
	if err != nil {
		t.Fatal(err)
	}
	sc, _ := ScopeFromContext(ctx)
	if held, _ := HeldFromContext(ctx); !held || len(sc.Hostnames) != 1 || sc.Hostnames[0] != "x" {
		t.Errorf("BindEngagement: held %v scope %+v (the stored scope must win)", held, sc)
	}
}
