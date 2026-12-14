package postgres

import (
	"context"
	"encoding/json"
	"testing"
)

// A recipe a proven exploit produced outranks one the agent supplied; a
// recipe is kept only for the engagement's own finding.
func TestRetestRecipes(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRoEFixture(t)
	eng := f.start(t, "recipes", EngagementInProgress)
	other := f.start(t, "recipes-other", EngagementInProgress)
	fid, _, err := f.engs.RecordFinding(ctx, RecordFindingInput{EngagementID: eng.ID, TargetID: eng.TargetID, Title: "x", Severity: "LOW", Fingerprint: "fp-recipe"})
	if err != nil {
		t.Fatal(err)
	}
	store := NewRetestRecipes(f.pool)
	put := func(engID int64, source, marker string) bool {
		t.Helper()
		ok, err := store.Put(ctx, RetestRecipe{FindingID: fid, EngagementID: engID, Source: source, Recipe: json.RawMessage(`{"m":"` + marker + `"}`)})
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if _, found, err := store.Get(ctx, fid); err != nil || found {
		t.Fatalf("a finding without a recipe = %v, %v", found, err)
	}
	if !put(eng.ID, RecipeSourceAgent, "agent-1") || !put(eng.ID, RecipeSourceAgent, "agent-2") {
		t.Fatal("an agent recipe was not stored")
	}
	if !put(eng.ID, RecipeSourceExploit, "exploit") {
		t.Fatal("an exploit recipe did not replace the agent's")
	}
	if put(eng.ID, RecipeSourceAgent, "agent-3") {
		t.Error("an agent recipe replaced an exploit's")
	}
	if put(other.ID, RecipeSourceExploit, "elsewhere") {
		t.Error("a recipe was kept for another engagement's finding")
	}
	got, found, err := store.Get(ctx, fid)
	if err != nil || !found || got.Source != RecipeSourceExploit || string(got.Recipe) != `{"m": "exploit"}` || got.EngagementID != eng.ID {
		t.Errorf("recipe = %+v (%s), %v, %v", got, got.Recipe, found, err)
	}
	if _, err := store.Put(ctx, RetestRecipe{FindingID: fid, EngagementID: eng.ID, Source: "guess", Recipe: json.RawMessage(`{}`)}); err == nil {
		t.Error("an unknown source was taken")
	}
	var none *RetestRecipes
	if _, err := none.Put(ctx, RetestRecipe{}); err == nil {
		t.Error("a nil store stored")
	}
	if _, _, err := none.Get(ctx, 1); err == nil {
		t.Error("a nil store read")
	}
	if NewRetestRecipes(nil) != nil {
		t.Error("a store without a pool")
	}
	f.pool.Close()
	if _, err := store.Put(ctx, RetestRecipe{FindingID: fid, EngagementID: eng.ID, Source: RecipeSourceAgent, Recipe: json.RawMessage(`{}`)}); err == nil {
		t.Error("a closed database stored")
	}
	if _, _, err := store.Get(ctx, fid); err == nil {
		t.Error("a closed database read")
	}
}

// The predicate's marker is on the attempt row, so the check can be run again
// from the row alone.
func TestAttemptKeepsItsPredicateMarker(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRoEFixture(t)
	eng := f.start(t, "marker", EngagementInProgress)
	att, err := NewExploitAttempts(f.pool).Record(ctx, RecordAttemptInput{EngagementID: eng.ID, TargetAsset: "a", Technique: "t",
		Mode: AttemptModeDryRun, Outcome: OutcomePlanned, PredicateKind: "output_contains", PredicateMarker: "uid=0("})
	if err != nil || att.PredicateMarker != "uid=0(" {
		t.Errorf("attempt = %+v, %v", att, err)
	}
}
