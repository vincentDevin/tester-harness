package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestObjectivesNilReceiverGuards(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	if NewObjectives(nil) != nil {
		t.Error("NewObjectives(nil) must return a nil store")
	}
	var o *Objectives
	if _, err := o.Add(ctx, Objective{}); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Errorf("Add = %v", err)
	}
	if _, err := o.Get(ctx, 1); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Errorf("Get = %v", err)
	}
	if _, err := o.List(ctx, ListFilter{}); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Errorf("List = %v", err)
	}
	if _, err := o.Update(ctx, 1, "pending", nil); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Errorf("Update = %v", err)
	}
}

func TestObjectivesValidationAndNotFound(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewObjectives(newTestPool(t))

	cases := []struct {
		name string
		in   Objective
		want string
	}{
		{"blank title", Objective{Title: "  ", Phase: "recon"}, "title is required"},
		{"blank phase", Objective{Title: "t", Phase: " "}, "phase is required"},
		{"bad status", Objective{Title: "t", Phase: "recon", Status: "nope"}, "invalid status"},
	}
	for _, c := range cases {
		if _, err := store.Add(ctx, c.in); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: Add = %v, want %q", c.name, err, c.want)
		}
	}

	if _, err := store.Get(ctx, 4242); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get(unknown) = %v, want ErrNotFound", err)
	}
	if _, err := store.Update(ctx, 4242, "complete", nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("Update(unknown) = %v, want ErrNotFound", err)
	}
	if _, err := store.Update(ctx, 1, "bogus", nil); err == nil || !strings.Contains(err.Error(), "invalid status") {
		t.Errorf("Update(bad status) = %v", err)
	}
}

func TestObjectivesUpdateNotesAndEngagementFilter(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	engs, _, pool := newEngagementsStore(t)
	store := NewObjectives(pool)
	e, err := engs.Start(ctx, Engagement{Name: "o", Target: "host.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	eng := e.ID
	scoped, err2 := store.Add(ctx, Objective{EngagementID: &eng, Title: "scoped", Phase: "recon", Notes: "first"})
	if err2 != nil {
		t.Fatal(err2)
	}
	if _, err := store.Add(ctx, Objective{Title: "shared", Phase: "recon"}); err != nil {
		t.Fatal(err)
	}
	if scoped.EngagementID == nil || *scoped.EngagementID != eng || scoped.Status != "pending" || len(scoped.DependsOn) != 0 {
		t.Fatalf("scoped = %+v, want the engagement, pending, empty deps", scoped)
	}

	// nil notes leaves them alone; a non-nil pointer replaces (including with "").
	up, err := store.Update(ctx, scoped.ID, "in_progress", nil)
	if err != nil || up.Status != "in_progress" || up.Notes != "first" {
		t.Fatalf("Update(nil notes) = %+v, %v, want notes kept", up, err)
	}
	empty := ""
	up, err = store.Update(ctx, scoped.ID, "blocked", &empty)
	if err != nil || up.Status != "blocked" || up.Notes != "" {
		t.Fatalf("Update(empty notes) = %+v, %v, want notes cleared", up, err)
	}
	newNotes := "done by hand"
	up, err = store.Update(ctx, scoped.ID, "complete", &newNotes)
	if err != nil || up.Notes != newNotes || !up.UpdatedAt.After(up.CreatedAt) && !up.UpdatedAt.Equal(up.CreatedAt) {
		t.Fatalf("Update(notes) = %+v, %v", up, err)
	}

	got, err := store.List(ctx, ListFilter{EngagementID: &eng, Status: "complete", Phase: "recon"})
	if err != nil || len(got) != 1 || got[0].ID != scoped.ID {
		t.Fatalf("List(filtered) = %+v, %v, want only the scoped objective", got, err)
	}
	other := eng + 1000
	if got, _ := store.List(ctx, ListFilter{EngagementID: &other}); len(got) != 0 {
		t.Errorf("List(other engagement) = %d rows, want 0", len(got))
	}
}

func TestObjectivesClosedPool(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewObjectives(closedPoolForStoreCov(t))
	if _, err := store.Add(ctx, Objective{Title: "t", Phase: "p"}); err == nil || !strings.Contains(err.Error(), "insert objective") {
		t.Errorf("Add = %v", err)
	}
	if _, err := store.Get(ctx, 1); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("Get = %v", err)
	}
	if _, err := store.List(ctx, ListFilter{}); err == nil || !strings.Contains(err.Error(), "list objectives") {
		t.Errorf("List = %v", err)
	}
	if _, err := store.Update(ctx, 1, "pending", nil); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("Update = %v", err)
	}
}
