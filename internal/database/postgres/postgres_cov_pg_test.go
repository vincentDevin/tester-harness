package postgres

import (
	"context"
	"strings"
	"testing"

	"tester-harness/internal/testkit/pgtest"

	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"
)

// closedPoolForStoreCov returns a migrated pool that is already closed, so
// every query fails and exercises the stores' error-wrapping branches.
func closedPoolForStoreCov(t *testing.T) *Pool {
	t.Helper()
	pool := newTestPool(t)
	pool.Close()
	return pool
}

func TestNewBootstrapConnectFailure(t *testing.T) {
	t.Parallel()
	pool, err := New(context.Background(), "postgres://127.0.0.1:1/none?sslmode=disable&connect_timeout=1", zap.NewNop())
	if err == nil || pool != nil {
		t.Fatalf("New = (%v, %v), want a connect error", pool, err)
	}
	if !strings.Contains(err.Error(), "bootstrap connect") {
		t.Errorf("err = %q, want bootstrap connect context", err)
	}
}

func TestNewIsIdempotentOnMigratedDatabase(t *testing.T) {
	t.Parallel()
	dsn := pgtest.Acquire(t)
	ctx := context.Background()
	first, err := New(ctx, dsn, zap.NewNop())
	if err != nil {
		t.Fatalf("first New = %v", err)
	}
	t.Cleanup(first.Close)
	var before int
	if err := first.QueryRow(ctx, `SELECT count(*) FROM harness.schema_migrations`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	second, err := New(ctx, dsn, zap.NewNop())
	if err != nil {
		t.Fatalf("second New = %v, want nil on an already-migrated database", err)
	}
	t.Cleanup(second.Close)
	var after int
	if err := second.QueryRow(ctx, `SELECT count(*) FROM harness.schema_migrations`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if before == 0 || before != after {
		t.Errorf("migrations recorded before=%d after=%d, want equal and non-zero", before, after)
	}
}

func TestRunMigrationsErrorBranches(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("closed pool fails bootstrap", func(t *testing.T) {
		t.Parallel()
		pool := closedPoolForStoreCov(t)
		err := pool.runMigrations(ctx)
		if err == nil || !strings.Contains(err.Error(), "bootstrap") {
			t.Fatalf("runMigrations = %v, want bootstrap error", err)
		}
	})

	t.Run("ledger without name column fails the applied check", func(t *testing.T) {
		t.Parallel()
		pool := newTestPool(t)
		if _, err := pool.Exec(ctx, `DROP TABLE harness.schema_migrations; CREATE TABLE harness.schema_migrations (applied_at TIMESTAMPTZ)`); err != nil {
			t.Fatal(err)
		}
		err := pool.runMigrations(ctx)
		if err == nil || !strings.Contains(err.Error(), "check migration") {
			t.Fatalf("runMigrations = %v, want check migration error", err)
		}
	})

	t.Run("replaying applied migrations fails at apply", func(t *testing.T) {
		t.Parallel()
		pool := newTestPool(t)
		if _, err := pool.Exec(ctx, `DELETE FROM harness.schema_migrations`); err != nil {
			t.Fatal(err)
		}
		err := pool.runMigrations(ctx)
		if err == nil || !strings.Contains(err.Error(), "apply 0001_init.sql") {
			t.Fatalf("runMigrations = %v, want apply error on the first migration", err)
		}
	})
}

func TestNewSurfacesMigrationLedgerFailure(t *testing.T) {
	t.Parallel()
	dsn := pgtest.Acquire(t)
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`CREATE SCHEMA harness`,
		`CREATE TABLE harness.schema_migrations (name TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now(), CHECK (false))`,
	} {
		if _, err := conn.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	_ = conn.Close(ctx)

	pool, err := New(ctx, dsn, zap.NewNop())
	if err == nil || pool != nil {
		t.Fatalf("New = (%v, %v), want a migration error", pool, err)
	}
	if !strings.Contains(err.Error(), "run migrations") || !strings.Contains(err.Error(), "record 0001_init.sql") {
		t.Errorf("err = %q, want run-migrations / record context", err)
	}
}

func TestNewBootstrapStatementFailure(t *testing.T) {
	t.Parallel()
	dsn := pgtest.Acquire(t)
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	readOnly := dsn + sep + "options=-c%20default_transaction_read_only%3Don"
	pool, err := New(context.Background(), readOnly, zap.NewNop())
	if err == nil || pool != nil {
		t.Fatalf("New = (%v, %v), want a bootstrap error on a read-only session", pool, err)
	}
	if !strings.Contains(err.Error(), "bootstrap \"CREATE SCHEMA") {
		t.Errorf("err = %q, want the failing bootstrap statement named", err)
	}
}
