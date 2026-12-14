package postgres

import (
	"context"
	"strings"
	"testing"
)

// D4 — the coverage denominator.
//
// This set is the bottom half of every coverage fraction the product reports,
// so the tests here are about it being deliberate and stable: a technique
// cannot slip in unvalidated, and it cannot be counted twice.

func campaignFixture(t *testing.T) (*CampaignTechniques, Engagement) {
	t.Helper()
	_, pool, eng := seedAttemptFixture(t, "d4-campaign")
	return NewCampaignTechniques(pool), eng
}

func TestCampaignAddIsIdempotent(t *testing.T) {
	t.Parallel()
	store, eng := campaignFixture(t)
	ctx := context.Background()

	if _, err := store.Add(ctx, eng.ID, []string{"T1190", "T1059.001"}, "initial scoping", "operator"); err != nil {
		t.Fatalf("add: %v", err)
	}
	// Adding the same technique again, plus a duplicate within one call.
	rows, err := store.Add(ctx, eng.ID, []string{"T1190", "T1190", "T1210"}, "", "operator")
	if err != nil {
		t.Fatalf("re-add: %v", err)
	}
	if len(rows) != 3 {
		t.Fatalf("campaign has %d techniques, want 3 — a duplicate would double-count the "+
			"denominator and silently change every percentage on the page", len(rows))
	}
	// Sorted, so a caller's output is deterministic without re-sorting.
	if rows[0].ATTCKTechniqueID != "T1059.001" || rows[2].ATTCKTechniqueID != "T1210" {
		t.Errorf("campaign is not sorted by id: %v", []string{
			rows[0].ATTCKTechniqueID, rows[1].ATTCKTechniqueID, rows[2].ATTCKTechniqueID})
	}
}

// TestCampaignRejectsUnknownTechniques: unlike exploit_attempts, which drops a
// bad id to preserve the audit row, a campaign entry is a forward-looking
// declaration with nothing to lose by being refused — and a technique the
// catalogue cannot place has no tactic to sit under, so it would be an
// invisible row in the denominator.
func TestCampaignRejectsUnknownTechniques(t *testing.T) {
	t.Parallel()
	store, eng := campaignFixture(t)
	ctx := context.Background()

	for _, bad := range []string{"T9999", "T1190.999", "nonsense", ""} {
		if _, err := store.Add(ctx, eng.ID, []string{bad}, "", "operator"); err == nil {
			t.Errorf("accepted %q into the coverage denominator", bad)
		}
	}
	// And nothing was written by the failed attempts.
	rows, err := store.List(ctx, eng.ID)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(rows) != 0 {
		t.Errorf("a rejected add left %d rows behind", len(rows))
	}
}

// TestCampaignRejectsTheWholeBatchOnOneBadID: a partially-applied campaign is
// worse than a refused one, because the operator would believe they declared a
// set they did not.
func TestCampaignRejectsTheWholeBatchOnOneBadID(t *testing.T) {
	t.Parallel()
	store, eng := campaignFixture(t)
	ctx := context.Background()

	if _, err := store.Add(ctx, eng.ID, []string{"T1190", "T9999", "T1210"}, "", "operator"); err == nil {
		t.Fatal("a batch containing an invalid technique was accepted")
	}
	rows, _ := store.List(ctx, eng.ID)
	if len(rows) != 0 {
		t.Errorf("the valid half of a rejected batch was written: %d rows", len(rows))
	}
}

func TestCampaignNormalizesAndResolvesNames(t *testing.T) {
	t.Parallel()
	store, eng := campaignFixture(t)
	rows, err := store.Add(context.Background(), eng.ID, []string{" t1190 "}, "", "operator")
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	if rows[0].ATTCKTechniqueID != "T1190" {
		t.Errorf("id = %q, want normalized T1190", rows[0].ATTCKTechniqueID)
	}
	// Resolved on read rather than stored, so the two cannot drift on a bump.
	if !strings.Contains(rows[0].TechniqueName, "Exploit Public-Facing") {
		t.Errorf("technique_name = %q, want the ATT&CK name", rows[0].TechniqueName)
	}
}

func TestCampaignRemove(t *testing.T) {
	t.Parallel()
	store, eng := campaignFixture(t)
	ctx := context.Background()
	if _, err := store.Add(ctx, eng.ID, []string{"T1190", "T1210"}, "", "operator"); err != nil {
		t.Fatalf("add: %v", err)
	}
	if err := store.Remove(ctx, eng.ID, "t1190"); err != nil {
		t.Fatalf("remove: %v", err)
	}
	rows, _ := store.List(ctx, eng.ID)
	if len(rows) != 1 || rows[0].ATTCKTechniqueID != "T1210" {
		t.Errorf("after remove: %v", rows)
	}
	// Removing something absent satisfies the caller's intent either way.
	if err := store.Remove(ctx, eng.ID, "T1059"); err != nil {
		t.Errorf("removing an absent technique errored: %v", err)
	}
}

func TestCampaignIsScopedToItsEngagement(t *testing.T) {
	t.Parallel()
	store, eng := campaignFixture(t)
	other, otherEng := campaignFixture(t)
	ctx := context.Background()

	if _, err := store.Add(ctx, eng.ID, []string{"T1190"}, "", "operator"); err != nil {
		t.Fatalf("add: %v", err)
	}
	rows, err := other.List(ctx, otherEng.ID)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(rows) != 0 {
		t.Errorf("another engagement's campaign leaked %d techniques", len(rows))
	}
}
