package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// Where a retest recipe came from.
const (
	RecipeSourceExploit = "exploit"
	RecipeSourceAgent   = "agent"
)

// RetestRecipes keeps each finding's confirming check, to re-run on a retest.
type RetestRecipes struct{ pool *Pool }

// NewRetestRecipes returns the store over pool, or nil without one.
func NewRetestRecipes(pool *Pool) *RetestRecipes {
	if pool == nil {
		return nil
	}
	return &RetestRecipes{pool: pool}
}

// RetestRecipe is a finding's stored recipe.
type RetestRecipe struct {
	FindingID    int64           `json:"finding_id"`
	EngagementID int64           `json:"engagement_id"`
	Recipe       json.RawMessage `json:"recipe"`
	Source       string          `json:"source"`
	AttemptID    *int64          `json:"attempt_id,omitempty"`
	UpdatedAt    time.Time       `json:"updated_at"`
}

// Put stores the finding's recipe. A recipe a proven exploit produced is
// never replaced by one the agent supplied; Put reports whether it stored.
func (r *RetestRecipes) Put(ctx context.Context, in RetestRecipe) (bool, error) {
	if r == nil {
		return false, errors.New("retest recipes store: postgres not configured")
	}
	if in.Source != RecipeSourceExploit && in.Source != RecipeSourceAgent {
		return false, fmt.Errorf("a recipe's source is %q or %q, not %q", RecipeSourceExploit, RecipeSourceAgent, in.Source)
	}
	tag, err := r.pool.Exec(ctx, `
		INSERT INTO harness.finding_retest_recipes (finding_id, engagement_id, recipe, source, attempt_id)
		SELECT v.id, v.engagement_id, $3, $4, $5 FROM harness.vulnerabilities v WHERE v.id = $1 AND v.engagement_id = $2
		ON CONFLICT (finding_id) DO UPDATE
		   SET recipe = EXCLUDED.recipe, source = EXCLUDED.source, attempt_id = EXCLUDED.attempt_id, updated_at = now()
		 WHERE finding_retest_recipes.source <> 'exploit' OR EXCLUDED.source = 'exploit'`,
		in.FindingID, in.EngagementID, []byte(in.Recipe), in.Source, in.AttemptID)
	if err != nil {
		return false, fmt.Errorf("store retest recipe: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// Get returns the finding's recipe, and false when it has none.
func (r *RetestRecipes) Get(ctx context.Context, findingID int64) (RetestRecipe, bool, error) {
	if r == nil {
		return RetestRecipe{}, false, errors.New("retest recipes store: postgres not configured")
	}
	var out RetestRecipe
	var raw []byte
	err := r.pool.QueryRow(ctx, `SELECT finding_id, engagement_id, recipe, source, attempt_id, updated_at
		FROM harness.finding_retest_recipes WHERE finding_id = $1`, findingID).
		Scan(&out.FindingID, &out.EngagementID, &raw, &out.Source, &out.AttemptID, &out.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return RetestRecipe{}, false, nil
	}
	if err != nil {
		return RetestRecipe{}, false, fmt.Errorf("read retest recipe: %w", err)
	}
	out.Recipe = raw
	return out, true, nil
}
