package postgres

import (
	"context"
	"testing"
	"time"

	"tester-harness/internal/testkit/pgtest"

	"go.uber.org/zap"
)

// newTestPool provisions an ephemeral database via pgtest and runs
// postgres.New against it — which IS the migrations-from-zero path under
// test: schema + extension bootstrap, all embedded migrations, search_path,
// pgvector type registration. Skips when HARNESS_TEST_PG_DSN is
// unset.
func newTestPool(t *testing.T) *Pool {
	t.Helper()
	dsn := pgtest.Acquire(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	pool, err := New(ctx, dsn, zap.NewNop())
	if err != nil {
		t.Fatalf("postgres.New = %v, want nil (an empty database must migrate from zero)", err)
	}
	t.Cleanup(pool.Close)
	return pool
}
