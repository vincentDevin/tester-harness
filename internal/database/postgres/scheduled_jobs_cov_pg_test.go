package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestScheduledJobsNilReceiver(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	if NewScheduledJobs(nil) != nil {
		t.Error("NewScheduledJobs(nil) must return a nil store")
	}
	var s *ScheduledJobs
	checks := map[string]error{}
	_, checks["Create"] = s.Create(ctx, ScheduledJob{})
	_, checks["Get"] = s.Get(ctx, 1)
	_, checks["List"] = s.List(ctx, false)
	_, checks["ListEnabled"] = s.ListEnabled(ctx)
	checks["Delete"] = s.Delete(ctx, 1)
	_, checks["Disable"] = s.DisableForEngagement(ctx, 1)
	checks["SetEnabled"] = s.SetEnabled(ctx, 1, true)
	checks["UpdateRunTimes"] = s.UpdateRunTimes(ctx, 1, nil, nil)
	for name, err := range checks {
		if err == nil || !strings.Contains(err.Error(), "not configured") {
			t.Errorf("%s = %v, want not-configured error", name, err)
		}
	}
}

func TestScheduledJobsCreateValidation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewScheduledJobs(newTestPool(t))
	cases := []struct {
		name string
		in   ScheduledJob
		want string
	}{
		{"blank name", ScheduledJob{Name: " ", Kind: JobKindPlaybook, Cron: "@daily"}, "name is required"},
		{"bad kind", ScheduledJob{Name: "n", Kind: "bogus", Cron: "@daily"}, "invalid kind"},
		{"blank cron", ScheduledJob{Name: "n", Kind: JobKindPlaybook, Cron: " "}, "cron is required"},
		{"unknown engagement", ScheduledJob{Name: "n", Kind: JobKindPlaybook, Cron: "@daily", EngagementID: ptrInt64ForJobsCov(987654)}, "insert scheduled job"},
	}
	for _, c := range cases {
		if _, err := store.Create(ctx, c.in); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: Create = %v, want %q", c.name, err, c.want)
		}
	}
}

func ptrInt64ForJobsCov(v int64) *int64 { return &v }

func TestScheduledJobsLifecycle(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	engs, _, pool := newEngagementsStore(t)
	store := NewScheduledJobs(pool)
	eng, err := engs.Start(ctx, Engagement{Name: "sj", Target: "host.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	next := time.Now().UTC().Add(time.Hour).Truncate(time.Second)

	a, err := store.Create(ctx, ScheduledJob{
		Name: " nightly ", Kind: JobKindPlaybook, Cron: "0 2 * * *", Enabled: true, EngagementID: &eng.ID,
		Spec: json.RawMessage(`{"playbook":"recon"}`), NextRunAt: &next,
	})
	if err != nil {
		t.Fatal(err)
	}
	if a.Name != "nightly" || !a.Enabled || a.NextRunAt == nil || !a.NextRunAt.Equal(next) || string(a.Spec) != `{"playbook": "recon"}` {
		t.Fatalf("created = %+v (spec %s)", a, a.Spec)
	}
	b, err := store.Create(ctx, ScheduledJob{Name: "off", Kind: JobKindTrigger, Cron: "@hourly", Spec: json.RawMessage(`null`)})
	if err != nil {
		t.Fatal(err)
	}
	if b.Enabled || string(b.Spec) != `{}` {
		t.Errorf("b = %+v (spec %s), want disabled with {} spec", b, b.Spec)
	}

	got, err := store.Get(ctx, a.ID)
	if err != nil || got.ID != a.ID || got.Cron != "0 2 * * *" {
		t.Fatalf("Get = %+v, %v", got, err)
	}
	if _, err := store.Get(ctx, 987654); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get(unknown) = %v, want ErrNotFound", err)
	}

	all, err := store.List(ctx, false)
	if err != nil || len(all) != 2 || all[0].ID != b.ID {
		t.Fatalf("List(all) = %+v, %v, want 2 newest-first", all, err)
	}
	en, err := store.ListEnabled(ctx)
	if err != nil || len(en) != 1 || en[0].ID != a.ID {
		t.Fatalf("ListEnabled = %+v, %v", en, err)
	}

	if err := store.SetEnabled(ctx, b.ID, true); err != nil {
		t.Fatal(err)
	}
	if en, _ := store.ListEnabled(ctx); len(en) != 2 {
		t.Errorf("enabled after SetEnabled = %d, want 2", len(en))
	}
	if err := store.SetEnabled(ctx, 987654, true); !errors.Is(err, ErrNotFound) {
		t.Errorf("SetEnabled(unknown) = %v", err)
	}

	last := time.Now().UTC().Truncate(time.Second)
	if err := store.UpdateRunTimes(ctx, a.ID, &last, nil); err != nil {
		t.Fatal(err)
	}
	got, _ = store.Get(ctx, a.ID)
	if got.LastRunAt == nil || !got.LastRunAt.Equal(last) || got.NextRunAt != nil {
		t.Errorf("run times = %v / %v, want last set and next cleared", got.LastRunAt, got.NextRunAt)
	}
	if err := store.UpdateRunTimes(ctx, 987654, nil, nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("UpdateRunTimes(unknown) = %v", err)
	}

	n, err := store.DisableForEngagement(ctx, eng.ID)
	if err != nil || n != 1 {
		t.Fatalf("DisableForEngagement = %d, %v, want 1", n, err)
	}
	if n, _ := store.DisableForEngagement(ctx, eng.ID); n != 0 {
		t.Errorf("second DisableForEngagement = %d, want 0", n)
	}

	if err := store.Delete(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.Delete(ctx, a.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("second Delete = %v, want ErrNotFound", err)
	}
}

func TestScheduledJobsClosedPool(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewScheduledJobs(closedPoolForStoreCov(t))
	errs := map[string]error{}
	_, errs["Create"] = store.Create(ctx, ScheduledJob{Name: "n", Kind: JobKindTrigger, Cron: "@daily"})
	_, errs["Get"] = store.Get(ctx, 1)
	_, errs["List"] = store.List(ctx, false)
	errs["Delete"] = store.Delete(ctx, 1)
	_, errs["Disable"] = store.DisableForEngagement(ctx, 1)
	errs["SetEnabled"] = store.SetEnabled(ctx, 1, true)
	errs["UpdateRunTimes"] = store.UpdateRunTimes(ctx, 1, nil, nil)
	for name, err := range errs {
		if err == nil || errors.Is(err, ErrNotFound) {
			t.Errorf("%s on closed pool = %v, want a wrapped query error", name, err)
		}
	}
}
