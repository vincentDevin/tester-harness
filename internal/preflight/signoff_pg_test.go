package preflight

import (
	"context"
	"testing"

	"go.uber.org/zap"

	"tester-harness/internal/config"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/testkit/pgtest"
	"tester-harness/internal/testkit/signofftest"
)

func TestCountActiveOperatorKeys(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dsn := pgtest.Acquire(t)
	pool, err := pgdb.New(ctx, dsn, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	cfg := &config.Config{}
	cfg.Database.DSN = dsn
	count := countActiveOperatorKeys(cfg)
	if n, err := count(ctx); err != nil || n != 0 {
		t.Fatalf("no operators: %d, %v", n, err)
	}
	ops := pgdb.NewOperators(pool)
	alice, keyID, _ := signofftest.Operator(t, ops, "alice", 1)
	signofftest.Operator(t, ops, "bob", 2)
	if n, err := count(ctx); err != nil || n != 2 {
		t.Fatalf("two operators: %d, %v", n, err)
	}
	if err := ops.RevokeKey(ctx, keyID, "rotated", nil); err != nil {
		t.Fatal(err)
	}
	if err := ops.Disable(ctx, alice.ID); err != nil {
		t.Fatal(err)
	}
	if n, err := count(ctx); err != nil || n != 1 {
		t.Errorf("after revoke and disable: %d, %v; want 1", n, err)
	}
}
