// Package postgres is the pgx-backed persistence layer. Pool wraps a
// *pgxpool.Pool, bootstrapping the "harness" schema, the pgvector extension,
// and the embedded SQL migrations on New; the per-domain store types (Targets,
// Engagements, and the rest across this package's files) hang their queries off
// that shared Pool.
package postgres

import (
	"context"
	"embed"
	"fmt"
	"io/fs"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pgvector/pgvector-go"
	pgxvector "github.com/pgvector/pgvector-go/pgx"
	"go.uber.org/zap"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

type Pool struct {
	*pgxpool.Pool
	logger *zap.Logger
	// faults, when set, runs every statement the stores send; only tests set it.
	faults faultHook
}

// dbtx runs statements: the pool or a transaction.
type dbtx interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// A faultHook stands between the stores and Postgres, failing the statements
// a test picks so the stores' error paths can be exercised.
type faultHook interface {
	exec(ctx context.Context, db dbtx, sql string, args []any) (pgconn.CommandTag, error)
	query(ctx context.Context, db dbtx, sql string, args []any) (pgx.Rows, error)
	queryRow(ctx context.Context, db dbtx, sql string, args []any) pgx.Row
	beginTx(ctx context.Context, db *pgxpool.Pool, opts pgx.TxOptions) (pgx.Tx, error)
}

// Exec, Query, QueryRow, Begin and BeginTx are the embedded pool's, run
// through the fault hook when one is set.

func (p *Pool) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	if p.faults != nil {
		return p.faults.exec(ctx, p.Pool, sql, args)
	}
	return p.Pool.Exec(ctx, sql, args...)
}

func (p *Pool) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	if p.faults != nil {
		return p.faults.query(ctx, p.Pool, sql, args)
	}
	return p.Pool.Query(ctx, sql, args...)
}

func (p *Pool) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	if p.faults != nil {
		return p.faults.queryRow(ctx, p.Pool, sql, args)
	}
	return p.Pool.QueryRow(ctx, sql, args...)
}

func (p *Pool) Begin(ctx context.Context) (pgx.Tx, error) {
	return p.BeginTx(ctx, pgx.TxOptions{})
}

func (p *Pool) BeginTx(ctx context.Context, opts pgx.TxOptions) (pgx.Tx, error) {
	if p.faults != nil {
		return p.faults.beginTx(ctx, p.Pool, opts)
	}
	return p.Pool.BeginTx(ctx, opts)
}

func New(ctx context.Context, dsn string, logger *zap.Logger) (*Pool, error) {

	bootstrapConn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return nil, fmt.Errorf("bootstrap connect to postgres: %w", err)
	}
	for _, stmt := range []string{
		`CREATE SCHEMA IF NOT EXISTS harness`,
		`CREATE EXTENSION IF NOT EXISTS vector`,
	} {
		if _, err := bootstrapConn.Exec(ctx, stmt); err != nil {
			_ = bootstrapConn.Close(ctx)
			return nil, fmt.Errorf("bootstrap %q: %w", stmt, err)
		}
	}
	_ = bootstrapConn.Close(ctx)

	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse pg dsn: %w", err)
	}

	if cfg.ConnConfig.RuntimeParams == nil {
		cfg.ConnConfig.RuntimeParams = map[string]string{}
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = "harness, public"

	cfg.AfterConnect = pgxvector.RegisterTypes

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("connect to postgres: %w", err)
	}

	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}

	p := &Pool{Pool: pool, logger: logger}

	if err := p.runMigrations(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("run migrations: %w", err)
	}

	logger.Info("Postgres ready",
		zap.String("schema", "harness"),
		zap.Int32("max_conns", cfg.MaxConns),
	)
	return p, nil
}

func (p *Pool) runMigrations(ctx context.Context) error {

	bootstrap := []string{
		`CREATE SCHEMA IF NOT EXISTS harness`,
		`CREATE EXTENSION IF NOT EXISTS vector`,
		`CREATE TABLE IF NOT EXISTS harness.schema_migrations (
			name        TEXT PRIMARY KEY,
			applied_at  TIMESTAMPTZ NOT NULL DEFAULT now()
		)`,
	}
	for _, stmt := range bootstrap {
		if _, err := p.Pool.Exec(ctx, stmt); err != nil {
			return fmt.Errorf("bootstrap %q: %w", stmt, err)
		}
	}

	entries, err := fs.ReadDir(migrationsFS, "migrations")
	if err != nil {
		return fmt.Errorf("read embedded migrations: %w", err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)

	for _, name := range names {
		var alreadyApplied bool
		err := p.Pool.QueryRow(ctx,
			`SELECT EXISTS(SELECT 1 FROM harness.schema_migrations WHERE name = $1)`,
			name,
		).Scan(&alreadyApplied)
		if err != nil {
			return fmt.Errorf("check migration %s: %w", name, err)
		}
		if alreadyApplied {
			continue
		}

		body, err := migrationsFS.ReadFile("migrations/" + name)
		if err != nil {
			return fmt.Errorf("read migration %s: %w", name, err)
		}

		tx, err := p.Pool.Begin(ctx)
		if err != nil {
			return fmt.Errorf("begin tx for %s: %w", name, err)
		}
		if _, err := tx.Exec(ctx, string(body)); err != nil {
			_ = tx.Rollback(ctx)
			return fmt.Errorf("apply %s: %w", name, err)
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO harness.schema_migrations(name) VALUES ($1)`, name,
		); err != nil {
			_ = tx.Rollback(ctx)
			return fmt.Errorf("record %s: %w", name, err)
		}
		if err := tx.Commit(ctx); err != nil {
			return fmt.Errorf("commit %s: %w", name, err)
		}
		p.logger.Info("Applied Postgres migration", zap.String("name", name))
	}

	return nil
}

type Vec = pgvector.Vector
