package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func TestTargetsNilReceiver(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	if NewTargets(nil) != nil {
		t.Error("NewTargets(nil) must return a nil store")
	}
	var s *Targets
	errs := map[string]error{}
	_, errs["Get"] = s.Get(ctx, uuid.New())
	_, errs["Create"] = s.Create(ctx, CreateTargetInput{})
	_, errs["Update"] = s.Update(ctx, uuid.New(), UpdateTargetInput{})
	errs["SoftDelete"] = s.SoftDelete(ctx, uuid.New())
	_, _, errs["List"] = s.List(ctx, TargetFilter{})
	_, errs["ByIdent"] = s.GetByPrimaryIdentifier(ctx, "x")
	_, errs["FindOrCreate"] = s.FindOrCreateByName(ctx, "x")
	_, errs["MaxFinding"] = s.MaxFindingCreatedAt(ctx, uuid.New())
	for name, err := range errs {
		if err == nil || !strings.Contains(err.Error(), "not configured") {
			t.Errorf("%s = %v, want not-configured error", name, err)
		}
	}
}

func TestTargetsCreateValidationAndDefaults(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewTargets(newTestPool(t))

	cases := []struct {
		name string
		in   CreateTargetInput
		want string
	}{
		{"blank name", CreateTargetInput{Name: " ", Kind: "host", PrimaryIdentifier: "a"}, "name is required"},
		{"bad kind", CreateTargetInput{Name: "n", Kind: "galaxy", PrimaryIdentifier: "a"}, "invalid kind"},
		{"blank identifier", CreateTargetInput{Name: "n", Kind: "host", PrimaryIdentifier: " "}, "primary_identifier is required"},
		{"missing parent", CreateTargetInput{Name: "n", Kind: "host", PrimaryIdentifier: "a", ParentTargetID: uuid.NullUUID{UUID: uuid.New(), Valid: true}}, "not found"},
	}
	for _, c := range cases {
		_, err := store.Create(ctx, c.in)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: Create = %v, want %q", c.name, err, c.want)
		}
	}
	_, err := store.Create(ctx, CreateTargetInput{Name: "n", Kind: "host", PrimaryIdentifier: "a", ParentTargetID: uuid.NullUUID{UUID: uuid.New(), Valid: true}})
	if !errors.Is(err, ErrNotFound) {
		t.Errorf("missing parent err = %v, want ErrNotFound", err)
	}

	got, err := store.Create(ctx, CreateTargetInput{Name: " n ", Kind: " domain ", PrimaryIdentifier: " example.com "})
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "n" || got.Kind != "domain" || got.PrimaryIdentifier != "example.com" {
		t.Errorf("trimmed fields = %+v", got)
	}
	if string(got.Metadata) != `{}` || string(got.Tags) != `[]` || got.ParentTargetID.Valid {
		t.Errorf("defaults = metadata %s tags %s parent %v, want {} [] none", got.Metadata, got.Tags, got.ParentTargetID)
	}
}

func TestTargetsUpdateBranches(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewTargets(newTestPool(t))

	parent, err := store.Create(ctx, CreateTargetInput{Name: "parent", Kind: "org", PrimaryIdentifier: "org.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	child, err := store.Create(ctx, CreateTargetInput{
		Name: "child", Kind: "host", PrimaryIdentifier: "198.51.100.7",
		Metadata: []byte(`{"os":"linux"}`), Tags: []byte(`["a"]`),
		ParentTargetID: uuid.NullUUID{UUID: parent.ID, Valid: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !child.ParentTargetID.Valid || child.ParentTargetID.UUID != parent.ID || string(child.Metadata) != `{"os": "linux"}` || string(child.Tags) != `["a"]` {
		t.Fatalf("child = %+v", child)
	}

	// No fields: falls through to Get, row unchanged.
	same, err := store.Update(ctx, child.ID, UpdateTargetInput{})
	if err != nil || same.Name != "child" || !same.UpdatedAt.Equal(child.UpdatedAt) {
		t.Fatalf("empty update = %+v, %v", same, err)
	}

	blank := " "
	if _, err := store.Update(ctx, child.ID, UpdateTargetInput{Name: &blank}); err == nil || !strings.Contains(err.Error(), "name cannot be empty") {
		t.Errorf("blank name = %v", err)
	}
	self := uuid.NullUUID{UUID: child.ID, Valid: true}
	if _, err := store.Update(ctx, child.ID, UpdateTargetInput{ParentTargetID: &self}); err == nil || !strings.Contains(err.Error(), "own parent") {
		t.Errorf("self parent = %v", err)
	}
	ghost := uuid.NullUUID{UUID: uuid.New(), Valid: true}
	if _, err := store.Update(ctx, child.ID, UpdateTargetInput{ParentTargetID: &ghost}); !errors.Is(err, ErrNotFound) {
		t.Errorf("ghost parent = %v, want ErrNotFound", err)
	}

	upd, err := store.Update(ctx, child.ID, UpdateTargetInput{
		Metadata: []byte(`{"os":"bsd"}`), Tags: []byte(`["b","c"]`),
		ParentTargetID: &uuid.NullUUID{}, // explicit detach
	})
	if err != nil {
		t.Fatal(err)
	}
	if string(upd.Metadata) != `{"os": "bsd"}` || string(upd.Tags) != `["b", "c"]` || upd.ParentTargetID.Valid {
		t.Errorf("updated = %+v, want metadata/tags replaced and parent detached", upd)
	}

	if _, err := store.Update(ctx, uuid.New(), UpdateTargetInput{Metadata: []byte(`{}`)}); !errors.Is(err, ErrNotFound) {
		t.Errorf("update unknown = %v, want ErrNotFound", err)
	}
	if err := store.SoftDelete(ctx, child.ID); err != nil {
		t.Fatal(err)
	}
	newName := "x"
	if _, err := store.Update(ctx, child.ID, UpdateTargetInput{Name: &newName}); !errors.Is(err, ErrNotFound) {
		t.Errorf("update soft-deleted = %v, want ErrNotFound", err)
	}
	// A soft-deleted target cannot be adopted as a parent.
	if _, err := store.Create(ctx, CreateTargetInput{Name: "g", Kind: "host", PrimaryIdentifier: "g", ParentTargetID: uuid.NullUUID{UUID: child.ID, Valid: true}}); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleted parent = %v, want ErrNotFound", err)
	}
	if err := store.SoftDelete(ctx, child.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("second SoftDelete = %v, want ErrNotFound", err)
	}
	if _, err := store.Get(ctx, uuid.New()); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get(unknown) = %v, want ErrNotFound", err)
	}
	// Get still returns soft-deleted rows.
	if g, err := store.Get(ctx, child.ID); err != nil || g.DeletedAt == nil {
		t.Errorf("Get(deleted) = %+v, %v, want the row with DeletedAt set", g, err)
	}
}

func TestTargetsListFilters(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewTargets(newTestPool(t))

	org, _ := store.Create(ctx, CreateTargetInput{Name: "Acme", Kind: "org", PrimaryIdentifier: "acme.example.com"})
	h1, err := store.Create(ctx, CreateTargetInput{Name: "web", Kind: "host", PrimaryIdentifier: "192.0.2.1", ParentTargetID: uuid.NullUUID{UUID: org.ID, Valid: true}})
	if err != nil {
		t.Fatal(err)
	}
	h2, _ := store.Create(ctx, CreateTargetInput{Name: "db", Kind: "host", PrimaryIdentifier: "192.0.2.2"})
	gone, _ := store.Create(ctx, CreateTargetInput{Name: "old", Kind: "host", PrimaryIdentifier: "192.0.2.3"})
	if err := store.SoftDelete(ctx, gone.ID); err != nil {
		t.Fatal(err)
	}

	ids := func(ts []Target) []uuid.UUID {
		out := make([]uuid.UUID, len(ts))
		for i, x := range ts {
			out[i] = x.ID
		}
		return out
	}

	all, total, err := store.List(ctx, TargetFilter{})
	if err != nil || total != 3 || len(all) != 3 {
		t.Fatalf("List() = %d/%d, %v, want 3 active", len(all), total, err)
	}
	if all[0].ID != h2.ID {
		t.Errorf("order = %v, want newest first", ids(all))
	}
	withDeleted, total, _ := store.List(ctx, TargetFilter{IncludeDeleted: true})
	if total != 4 || len(withDeleted) != 4 {
		t.Errorf("IncludeDeleted = %d/%d, want 4", len(withDeleted), total)
	}
	hosts, total, _ := store.List(ctx, TargetFilter{Kind: " host "})
	if total != 2 || len(hosts) != 2 {
		t.Errorf("kind=host = %d/%d, want 2", len(hosts), total)
	}
	roots, _, _ := store.List(ctx, TargetFilter{ParentID: "NULL"})
	if len(roots) != 2 {
		t.Errorf("parent=null = %d, want 2", len(roots))
	}
	kids, _, err := store.List(ctx, TargetFilter{ParentID: org.ID.String()})
	if err != nil || len(kids) != 1 || kids[0].ID != h1.ID {
		t.Errorf("parent=org = %v, %v, want just the web host", ids(kids), err)
	}
	if _, _, err := store.List(ctx, TargetFilter{ParentID: "not-a-uuid"}); err == nil || !strings.Contains(err.Error(), "invalid parent_id") {
		t.Errorf("bad parent = %v", err)
	}
	found, total, _ := store.List(ctx, TargetFilter{Search: "ACME"})
	if total != 1 || len(found) != 1 || found[0].ID != org.ID {
		t.Errorf("search name = %v/%d", ids(found), total)
	}
	found, _, _ = store.List(ctx, TargetFilter{Search: "192.0.2.2"})
	if len(found) != 1 || found[0].ID != h2.ID {
		t.Errorf("search identifier = %v", ids(found))
	}

	page, total, err := store.List(ctx, TargetFilter{Limit: 1, Offset: 1})
	if err != nil || len(page) != 1 || total != 3 || page[0].ID != all[1].ID {
		t.Errorf("page = %v total %d, %v, want second row with total 3", ids(page), total, err)
	}
	empty, total, _ := store.List(ctx, TargetFilter{Search: "nothing-matches"})
	if len(empty) != 0 || total != 0 {
		t.Errorf("no match = %d/%d", len(empty), total)
	}
}

func TestTargetsLookupsAndMaxFinding(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	engs, targets, pool := newEngagementsStore(t)

	if _, err := targets.GetByPrimaryIdentifier(ctx, "  "); err == nil || !strings.Contains(err.Error(), "required") {
		t.Errorf("blank ident = %v", err)
	}
	if _, err := targets.GetByPrimaryIdentifier(ctx, "missing.example.com"); !errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("missing ident = %v, want pgx.ErrNoRows", err)
	}
	if _, err := targets.FindOrCreateByName(ctx, " "); err == nil || !strings.Contains(err.Error(), "name is required") {
		t.Errorf("blank name = %v", err)
	}
	made, err := targets.FindOrCreateByName(ctx, " found.example.com ")
	if err != nil || made.Kind != "host" || made.PrimaryIdentifier != "found.example.com" {
		t.Fatalf("FindOrCreateByName = %+v, %v", made, err)
	}
	again, err := targets.FindOrCreateByName(ctx, "found.example.com")
	if err != nil || again.ID != made.ID {
		t.Errorf("second call = %+v, %v, want the existing row", again, err)
	}

	empty, err := targets.MaxFindingCreatedAt(ctx, made.ID)
	if err != nil || !empty.IsZero() {
		t.Errorf("MaxFindingCreatedAt(no findings) = %v, %v, want zero time", empty, err)
	}
	eng, err := engs.Start(ctx, Engagement{Name: "m", Target: "found.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO harness.vulnerabilities (fingerprint, title, severity, engagement_id, target_id) VALUES ('fp-1','f','high',$1,$2)`, eng.ID, made.ID); err != nil {
		t.Fatal(err)
	}
	latest, err := targets.MaxFindingCreatedAt(ctx, made.ID)
	if err != nil || latest.IsZero() {
		t.Errorf("MaxFindingCreatedAt = %v, %v, want a timestamp", latest, err)
	}
}

func TestTargetsClosedPool(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewTargets(closedPoolForStoreCov(t))
	id := uuid.New()
	name := "x"
	errs := map[string]error{}
	_, errs["Get"] = store.Get(ctx, id)
	_, errs["Create"] = store.Create(ctx, CreateTargetInput{Name: "n", Kind: "host", PrimaryIdentifier: "a"})
	_, errs["CreateParent"] = store.Create(ctx, CreateTargetInput{Name: "n", Kind: "host", PrimaryIdentifier: "a", ParentTargetID: uuid.NullUUID{UUID: id, Valid: true}})
	_, errs["Update"] = store.Update(ctx, id, UpdateTargetInput{Name: &name})
	_, errs["UpdateParent"] = store.Update(ctx, id, UpdateTargetInput{ParentTargetID: &uuid.NullUUID{UUID: uuid.New(), Valid: true}})
	errs["SoftDelete"] = store.SoftDelete(ctx, id)
	_, _, errs["List"] = store.List(ctx, TargetFilter{})
	_, errs["ByIdent"] = store.GetByPrimaryIdentifier(ctx, "x")
	_, errs["FindOrCreate"] = store.FindOrCreateByName(ctx, "x")
	_, errs["MaxFinding"] = store.MaxFindingCreatedAt(ctx, id)
	for n, err := range errs {
		if err == nil || errors.Is(err, ErrNotFound) {
			t.Errorf("%s on closed pool = %v, want a wrapped query error", n, err)
		}
	}
}
