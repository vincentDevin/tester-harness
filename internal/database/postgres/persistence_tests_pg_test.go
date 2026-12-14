package postgres

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

func TestPersistenceTestRoundTrip(t *testing.T) {
	t.Parallel()
	engagements, _, pool := newEngagementsStore(t)
	ctx := context.Background()
	eng, err := engagements.Start(ctx, Engagement{
		Name: "pt", Target: "lab.example", RoleID: "Default",
		Scope: json.RawMessage(`{"cidrs":["10.0.0.0/24"]}`),
	})
	if err != nil {
		t.Fatalf("start engagement: %v", err)
	}

	store := NewPersistenceTests(pool)
	now := time.Now().UTC().Truncate(time.Second)

	created, err := store.Create(ctx, PersistenceTest{
		EngagementID: eng.ID, Box: "dmz-01", TechniqueID: "linux-cron-beacon", ATTCK: "T1053.003",
		Kind: "persistence", Marker: "e1-abcd", TeardownCmd: "cleanup HARNESS-TEST e1-abcd",
		VerifyCmd: "grep -c HARNESS-TEST e1-abcd", Status: "pending", ExpiresAt: now.Add(time.Hour),
		DeployCmd: "echo deploy e1-abcd", Interpreter: "sh", Files: []string{"$HOME/.bashrc"},
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if created.ID == 0 || created.Status != "pending" {
		t.Fatalf("bad created row %+v", created)
	}

	got, err := store.Get(ctx, created.ID)
	if err != nil || got.TeardownCmd == "" || got.Marker != "e1-abcd" {
		t.Fatalf("get = (%+v, %v)", got, err)
	}
	if got.DeployCmd != "echo deploy e1-abcd" || got.Interpreter != "sh" || len(got.Files) != 1 || got.Files[0] != "$HOME/.bashrc" {
		t.Errorf("what the test runs = %q under %q writing %v", got.DeployCmd, got.Interpreter, got.Files)
	}

	if err := store.MarkDeployed(ctx, created.ID, now); err != nil {
		t.Fatal(err)
	}
	live, err := store.ListLive(ctx)
	if err != nil || len(live) != 1 {
		t.Fatalf("live = %d (%v), want 1", len(live), err)
	}

	if exp, _ := store.ListExpired(ctx, now); len(exp) != 0 {
		t.Fatalf("nothing should be expired at deploy time, got %d", len(exp))
	}
	if exp, _ := store.ListExpired(ctx, now.Add(2*time.Hour)); len(exp) != 1 {
		t.Fatalf("test should be expired 2h later, got %d", len(exp))
	}

	if err := store.MarkTornDown(ctx, created.ID, "reaped", now.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if live, _ := store.ListLive(ctx); len(live) != 0 {
		t.Fatalf("a torn-down test must not be live, got %d", len(live))
	}
	byEng, _ := store.ListByEngagement(ctx, eng.ID)
	if len(byEng) != 1 || byEng[0].Status != "reaped" {
		t.Fatalf("by engagement = %+v", byEng)
	}

	if err := store.MarkTornDown(ctx, created.ID, "bogus", now); err == nil {
		t.Error("an invalid teardown status must be rejected")
	}
}
