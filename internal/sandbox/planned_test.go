package sandbox

import (
	"context"
	"testing"
)

func TestBindingPlanned(t *testing.T) {
	b := NewBinding()
	b.SetPlanned(true)
	if b.Planned() {
		t.Error("an unbound binding reports a planned engagement")
	}
	b.Bind(7, "tid", "app.example.com", Scope{Hostnames: []string{"app.example.com"}})
	if !b.Planned() {
		t.Error("Bind cleared the planned flag set before it")
	}
	b.Unbind()
	if b.Planned() {
		t.Error("Unbind left the binding planned")
	}
	b.Bind(7, "tid", "app.example.com", Scope{})
	if b.Planned() {
		t.Error("Unbind did not clear the flag for the next engagement")
	}
}

func TestBindTo(t *testing.T) {
	b := NewBinding()
	BindTo(b, 7, "tid", "app.example.com", EngagementState{Scope: Scope{Hostnames: []string{"app.example.com"}}, Planned: true})
	if id, _, _ := b.Snapshot(); id != 7 || !b.Planned() {
		t.Fatalf("bound %d planned=%v, want 7 planned", id, b.Planned())
	}
	BindTo(b, 8, "tid", "app.example.com", EngagementState{})
	if id, _, _ := b.Snapshot(); id != 8 || b.Planned() {
		t.Fatalf("bound %d planned=%v, want 8 signed", id, b.Planned())
	}
}

func TestPlannedFromContext(t *testing.T) {
	if PlannedFromContext(context.Background()) {
		t.Error("no binder reported planned")
	}
	ctx, err := BindEngagement(context.Background(), 9, "tid", "app.example.com", []byte(`{"hostnames":["app.example.com"]}`), EngagementState{Planned: true})
	if err != nil {
		t.Fatal(err)
	}
	if !PlannedFromContext(ctx) {
		t.Error("BindEngagement(planned, RoERef{}) did not bind a planned engagement")
	}
	if sc, id := ScopeFromContext(ctx); id != 9 || sc.IsEmpty() {
		t.Errorf("scope = %+v (engagement %d)", sc, id)
	}
	ctx, _ = BindEngagement(context.Background(), 9, "", "", nil, EngagementState{})
	if PlannedFromContext(ctx) {
		t.Error("BindEngagement(signed, RoERef{}) bound a planned engagement")
	}
}
