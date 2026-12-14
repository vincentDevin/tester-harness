package serve

import (
	"context"
	"testing"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
)

// testAuthorizationID records a client authorization covering the test's
// engagement, since the accountability floor requires every engagement to
// cite one.
func testAuthorizationID(t *testing.T, dsn string) int64 {
	t.Helper()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, dsn, zap.NewNop())
	if err != nil {
		t.Fatalf("open pool for authorization: %v", err)
	}
	t.Cleanup(pool.Close)
	rec, _, err := pgdb.NewAuthorizations(pool).Create(ctx, pgdb.CreateAuthorizationInput{
		Title: "floor test", ClientName: "Example", Document: []byte("test authorization " + t.Name()), AttestedBy: "operator",
	})
	if err != nil {
		t.Fatalf("record test authorization: %v", err)
	}
	return rec.ID
}
