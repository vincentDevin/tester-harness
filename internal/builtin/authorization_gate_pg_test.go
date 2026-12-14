package builtin

import (
	"context"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/testkit/pgtest"
)

// An authorization recorded and attached by the operator satisfies the gate
// run_exploit and the beacon tests apply, inside its window and not outside it.
func TestAuthorizationInForceAfterAttach(t *testing.T) {
	t.Parallel()
	dsn := pgtest.Acquire(t)
	ctx := context.Background()
	pool, err := pgdb.New(ctx, dsn, zap.NewNop())
	if err != nil {
		t.Fatalf("postgres.New: %v", err)
	}
	t.Cleanup(pool.Close)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	authz := pgdb.NewAuthorizations(pool)
	d := exploitDeps{engagements: engs, authz: authz}

	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "gate", Target: "app.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatalf("start engagement: %v", err)
	}
	if id, why := authorizationInForce(ctx, d, eng.ID); id != nil || !strings.Contains(why, "cites no signed client authorization") {
		t.Fatalf("bare engagement = %v %q, want a refusal", id, why)
	}

	record := func(doc string, from, until time.Time) pgdb.Authorization {
		t.Helper()
		a, _, err := authz.Create(ctx, pgdb.CreateAuthorizationInput{
			Title: doc, ClientName: "Example Corp", Document: []byte(doc),
			ValidFrom: &from, ValidUntil: &until, AttestedBy: "operator",
		})
		if err != nil {
			t.Fatalf("record %s: %v", doc, err)
		}
		return a
	}
	now := time.Now()
	current := record("current letter", now.Add(-time.Hour), now.Add(time.Hour))
	if _, _, err := engs.SetAuthorization(ctx, eng.ID, current.ID, nil); err != nil {
		t.Fatalf("attach: %v", err)
	}
	if id, why := authorizationInForce(ctx, d, eng.ID); id == nil || *id != current.ID {
		t.Fatalf("attached engagement = %v %q, want authorization %d in force", id, why, current.ID)
	}

	lapsed := record("lapsed letter", now.Add(-48*time.Hour), now.Add(-24*time.Hour))
	if _, _, err := engs.SetAuthorization(ctx, eng.ID, lapsed.ID, nil); err != nil {
		t.Fatalf("attach lapsed: %v", err)
	}
	if id, why := authorizationInForce(ctx, d, eng.ID); id != nil || !strings.Contains(why, "expired") {
		t.Errorf("lapsed authorization = %v %q, want an expiry refusal", id, why)
	}

	if _, why := authorizationInForce(ctx, d, eng.ID+1000); !strings.Contains(why, "could not be loaded") {
		t.Errorf("unknown engagement reason = %q", why)
	}
	if _, why := authorizationInForce(ctx, exploitDeps{engagements: engs}, eng.ID); !strings.Contains(why, "Postgres is not configured") {
		t.Errorf("no store reason = %q", why)
	}
}
