package builtin

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/evidence"
	"tester-harness/internal/mcp"
	"tester-harness/internal/proof"
	"tester-harness/internal/redact"
	"tester-harness/internal/retest"
	"tester-harness/internal/sandbox"
)

// keepExploitRecipe stores, for a finding an exploit just proved, the recipe
// that re-runs the proof on a retest: the module and its options with their
// secrets masked (named in needs_secrets), the predicate that held, and a
// check that the target answers. A failure is logged; the attempt stands.
func keepExploitRecipe(ctx context.Context, d exploitDeps, engID, findingID, attemptID int64, technique, target string,
	options, safeOptions map[string]any, predicate proof.Predicate, sandboxName string) {
	if d.recipes == nil {
		return
	}
	var masked []string
	for k := range options {
		if redact.IsCredentialKey(k) {
			masked = append(masked, k)
		}
	}
	recipe, err := retest.FromExploit(technique, target, safeOptions, masked, predicate, sandboxName)
	if err == nil {
		var raw []byte
		if raw, err = json.Marshal(recipe); err == nil {
			_, err = d.recipes.Put(ctx, pgdb.RetestRecipe{FindingID: findingID, EngagementID: engID, Recipe: raw,
				Source: pgdb.RecipeSourceExploit, AttemptID: &attemptID})
		}
	}
	if err != nil {
		d.logger.Warn("Could not keep the finding's retest recipe", zap.Int64("finding_id", findingID),
			zap.Int64("attempt_id", attemptID), zap.Error(err))
	}
}

// recipeArg reads record_vulnerability's retest argument: nil when absent,
// an error the agent can act on when it is malformed, names a tool that does
// not exist, or reaches outside the engagement's scope.
func recipeArg(ctx context.Context, server *mcp.Server, raw any) (*retest.Recipe, error) {
	if raw == nil {
		return nil, nil
	}
	data, err := json.Marshal(raw)
	if err != nil {
		return nil, fmt.Errorf("retest: %w", err)
	}
	recipe, err := retest.Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%w. A retest recipe is {steps, predicate, answered}; omit it if the finding has no confirming check", err)
	}
	known := map[string]bool{}
	for _, t := range server.GetAllTools() {
		known[t.Name] = true
	}
	for _, t := range recipe.Tools() {
		if !known[t] {
			return nil, fmt.Errorf("retest: %q is not a tool here", t)
		}
	}
	scope, _ := sandbox.ScopeFromContext(ctx)
	if err := scope.Allow(recipe.Targets()); err != nil {
		return nil, fmt.Errorf("retest: a step reaches outside the engagement's scope: %w", err)
	}
	return &recipe, nil
}

// maxRecipeEvidence bounds the evidence a recipe's predicate is read against.
const maxRecipeEvidence = 4 << 20

// keepAgentRecipe stores the agent's recipe for a finding only when its
// predicate holds against the finding's evidence now: a predicate that never
// matched would make every retest read as fixed. It returns the note the
// agent is told.
func keepAgentRecipe(ctx context.Context, d vulnerabilityDeps, engID, findingID int64, recipe retest.Recipe) string {
	const manual = "\n\nRETEST: this finding needs a manual retest. "
	if d.recipes == nil || d.evidence == nil {
		return manual + "Retest recipes need the database and the evidence store."
	}
	if !proof.Evaluate(recipe.Predicate, findingEvidence(ctx, d, findingID)).Held {
		return manual + "The recipe's predicate (" + recipe.Predicate.Describe() + ") does not hold against the evidence " +
			"linked to it, so a retest could never tell fixed from not looked for."
	}
	raw, err := json.Marshal(recipe)
	if err == nil {
		var stored bool
		stored, err = d.recipes.Put(ctx, pgdb.RetestRecipe{FindingID: findingID, EngagementID: engID, Recipe: raw, Source: pgdb.RecipeSourceAgent})
		if err == nil && !stored {
			return "\n\nRETEST: an exploit already proved this finding; its recipe is kept, not yours."
		}
	}
	if err != nil {
		d.logger.Warn("Could not keep the finding's retest recipe", zap.Int64("finding_id", findingID), zap.Error(err))
		return manual + "The recipe could not be stored."
	}
	return "\n\nRETEST: the recipe is kept; a retest re-runs it and reads the finding as fixed only if the target answers and the predicate no longer holds."
}

// findingEvidence is what a finding's evidence says: the output of the tool
// runs linked to it and the captured exchanges it cites.
func findingEvidence(ctx context.Context, d vulnerabilityDeps, findingID int64) string {
	var b strings.Builder
	add := func(sha string) {
		if body, err := d.evidence.Get(sha); err == nil && b.Len() < maxRecipeEvidence {
			b.Write(body[:min(len(body), maxRecipeEvidence-b.Len())])
			b.WriteByte('\n')
		}
	}
	if d.toolRuns != nil {
		if runs, err := d.toolRuns.ListForFinding(ctx, findingID); err == nil {
			for _, r := range runs {
				if sha, ok := evidence.ParseAddress(r.StdoutAddress); ok {
					add(sha)
				}
			}
		}
	}
	if d.exchanges != nil {
		if cited, err := d.exchanges.CitedBy(ctx, findingID); err == nil {
			for _, x := range cited {
				add(x.EvidenceSHA256)
			}
		}
	}
	return b.String()
}
