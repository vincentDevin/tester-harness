// Package pgtest provisions ephemeral Postgres databases for integration
// tests. Import it ONLY from _test.go files — nothing in the
// production tree may depend on this package (it ships in the prod module
// solely because Go has no test-only package visibility; the linker never
// includes it).
//
// Contract: Acquire returns a DSN to a freshly-created EMPTY database on the
// server named by HARNESS_TEST_PG_DSN, and drops it in t.Cleanup. Each consumer
// runs postgres.New (or its own pool) against that DSN itself — pgtest must
// NOT import internal/database/postgres, or the postgres package's own
// same-package tests would form an import cycle.
//
// The env var carries an ADMIN DSN in URL form, e.g.
//
//	postgres://postgres:harness-test@localhost:5433/postgres?sslmode=disable
//
// The role needs CREATEDB; pgvector is a trusted extension on the
// pgvector/pgvector images, so the ephemeral database's owner can CREATE
// EXTENSION vector without superuser. When the variable is unset every
// caller skips — local `go test ./...` stays green with no DB. In CI the
// variable points at the pgvector/pgvector:pg18 service (prod parity:
// PG 18 + vector; a plain postgres image fails at CREATE EXTENSION vector).
//
// Forward-compat seam: if self-provisioning (e.g. testcontainers-go) is ever
// wanted, it slots into Acquire's env-var-unset branch without touching any
// test — the env var always wins.
package pgtest

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// DSNEnv names the environment variable holding the admin DSN.
const DSNEnv = "HARNESS_TEST_PG_DSN"

var (
	dbCounter atomic.Int64
	sweepOnce sync.Once
)

// Acquire creates one empty ephemeral database on the server named by
// HARNESS_TEST_PG_DSN and returns a DSN pointing at it. The database is dropped
// (WITH FORCE) in t.Cleanup; register pool Close cleanups AFTER calling
// Acquire so LIFO ordering closes the pool before the drop. Skips the test
// when HARNESS_TEST_PG_DSN is unset; any failure after that is t.Fatal — a
// configured-but-broken server must fail loudly, never silently skip.
func Acquire(t *testing.T) string {
	t.Helper()

	// `go test -short` runs the unit tier only — every Postgres integration test
	// funnels through Acquire, so this one guard is the whole unit/integration seam.
	if testing.Short() {
		t.Skip("skipping Postgres integration test in -short mode")
	}

	adminDSN := os.Getenv(DSNEnv)
	if adminDSN == "" {
		t.Skipf("%s not set; skipping Postgres integration test", DSNEnv)
	}

	u, err := url.Parse(adminDSN)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		t.Fatalf("%s must be a URL-form postgres:// DSN (got %q): %v", DSNEnv, adminDSN, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	admin := connectAdmin(ctx, t, adminDSN)
	defer admin.Close(ctx)

	sweepOnce.Do(func() { sweepLeftovers(ctx, admin) })

	name := fmt.Sprintf("harness_test_%d_%d_%d", time.Now().Unix(), os.Getpid(), dbCounter.Add(1))
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()); err != nil {
		t.Fatalf("create ephemeral database %s: %v", name, err)
	}

	t.Cleanup(func() {
		dropCtx, dropCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer dropCancel()
		conn, err := pgx.Connect(dropCtx, adminDSN)
		if err != nil {
			t.Logf("pgtest: drop %s skipped (admin reconnect failed: %v)", name, err)
			return
		}
		defer conn.Close(dropCtx)
		// FORCE kills connections a mid-test t.Fatal may have leaked.
		if _, err := conn.Exec(dropCtx, "DROP DATABASE IF EXISTS "+pgx.Identifier{name}.Sanitize()+" WITH (FORCE)"); err != nil {
			t.Logf("pgtest: drop %s failed (the 1h leftover sweep will catch it): %v", name, err)
		}
	})

	child := *u
	child.Path = "/" + name
	return child.String()
}

// connectAdmin polls the admin DSN for up to ~60s. This doubles as the CI
// service-readiness wait: GitLab's port-wait does not cover Postgres's
// restart-during-initdb, and the golang job image has no pg_isready. The
// retry only engages when the env var is set, so the skip path stays
// instant.
func connectAdmin(ctx context.Context, t *testing.T, adminDSN string) *pgx.Conn {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		conn, err := pgx.Connect(ctx, adminDSN)
		if err == nil {
			return conn
		}
		lastErr = err
		select {
		case <-ctx.Done():
			t.Fatalf("pgtest: admin connect cancelled: %v (last error: %v)", ctx.Err(), lastErr)
		case <-time.After(500 * time.Millisecond):
		}
	}
	t.Fatalf("pgtest: admin connect to %s failed for 60s: %v", DSNEnv, lastErr)
	return nil
}

// sweepLeftovers best-effort drops harness_test_* databases older than one
// hour — orphans from killed test runs. The age gate is what makes FORCE
// safe here: it can never hit a live database belonging to a concurrently
// running sibling test binary of the same `go test ./...` invocation. All
// errors are ignored by design.
func sweepLeftovers(ctx context.Context, admin *pgx.Conn) {
	rows, err := admin.Query(ctx, "SELECT datname FROM pg_database WHERE datname LIKE 'harness_test_%'")
	if err != nil {
		return
	}
	var stale []string
	cutoff := time.Now().Add(-time.Hour).Unix()
	for rows.Next() {
		var name string
		if rows.Scan(&name) != nil {
			continue
		}
		// harness_test_<unixSeconds>_<pid>_<n>
		parts := strings.Split(name, "_")
		if len(parts) != 5 {
			continue
		}
		ts, err := strconv.ParseInt(parts[2], 10, 64)
		if err != nil || ts >= cutoff {
			continue
		}
		stale = append(stale, name)
	}
	rows.Close()
	for _, name := range stale {
		_, _ = admin.Exec(ctx, "DROP DATABASE IF EXISTS "+pgx.Identifier{name}.Sanitize()+" WITH (FORCE)")
	}
}
