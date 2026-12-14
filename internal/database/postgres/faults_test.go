package postgres

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// errFault is what an injected fault fails a statement with.
var errFault = errors.New("injected fault")

// The kinds of statement a fault set counts.
const (
	stmtExec   = "exec"
	stmtQuery  = "query"
	stmtRow    = "row"
	stmtBegin  = "begin"
	stmtCommit = "commit"
	stmtBatch  = "batch"
)

// faultSet counts the statements a pool and its transactions send and fails
// the nth: when it is sent or, for a query or a batch, when its results are
// read. Unarmed, it fails nothing.
type faultSet struct {
	mu    sync.Mutex
	nth   int  // the statement to fail, from 1; 0 when unarmed
	read  bool // fail reading the nth statement's results, not sending it
	sent  int
	kind  string // the nth statement's kind, once it is sent
	sql   string
	fired bool
}

// shot is what one armed run did: the nth statement's kind ("" when the run
// sent fewer) and SQL, and whether the fault fired.
type shot struct {
	kind, sql string
	fired     bool
}

// withFaults puts an unarmed fault set between p and Postgres.
func withFaults(p *Pool) *faultSet {
	f := &faultSet{}
	p.faults = f
	return f
}

func (f *faultSet) arm(nth int, read bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nth, f.read, f.sent, f.kind, f.sql, f.fired = nth, read, 0, "", "", false
}

func (f *faultSet) disarm() shot {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nth = 0
	return shot{kind: f.kind, sql: f.sql, fired: f.fired}
}

// send counts a statement and reports whether it fails as it is sent, or
// once its results are read.
func (f *faultSet) send(kind, sql string) (failSend, failRead bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.nth == 0 {
		return false, false
	}
	if f.sent++; f.sent != f.nth {
		return false, false
	}
	f.kind, f.sql = kind, sql
	if f.read {
		return false, kind == stmtQuery || kind == stmtBatch
	}
	f.fired = true
	return true, false
}

func (f *faultSet) fire() {
	f.mu.Lock()
	f.fired = true
	f.mu.Unlock()
}

func (f *faultSet) exec(ctx context.Context, db dbtx, sql string, args []any) (pgconn.CommandTag, error) {
	if fail, _ := f.send(stmtExec, sql); fail {
		return pgconn.CommandTag{}, errFault
	}
	return db.Exec(ctx, sql, args...)
}

func (f *faultSet) query(ctx context.Context, db dbtx, sql string, args []any) (pgx.Rows, error) {
	failSend, failRead := f.send(stmtQuery, sql)
	if failSend {
		return nil, errFault
	}
	rows, err := db.Query(ctx, sql, args...)
	if err != nil || !failRead {
		return rows, err
	}
	return &faultRows{Rows: rows, f: f}, nil
}

func (f *faultSet) queryRow(ctx context.Context, db dbtx, sql string, args []any) pgx.Row {
	if fail, _ := f.send(stmtRow, sql); fail {
		return errRow{}
	}
	return db.QueryRow(ctx, sql, args...)
}

func (f *faultSet) beginTx(ctx context.Context, db *pgxpool.Pool, opts pgx.TxOptions) (pgx.Tx, error) {
	if fail, _ := f.send(stmtBegin, "BEGIN"); fail {
		return nil, errFault
	}
	tx, err := db.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	return &faultTx{Tx: tx, f: f}, nil
}

// faultTx is a transaction whose statements the fault set counts too.
type faultTx struct {
	pgx.Tx
	f *faultSet
}

func (tx *faultTx) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	return tx.f.exec(ctx, tx.Tx, sql, args)
}

func (tx *faultTx) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	return tx.f.query(ctx, tx.Tx, sql, args)
}

func (tx *faultTx) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	return tx.f.queryRow(ctx, tx.Tx, sql, args)
}

// Commit fails by rolling back, as a commit the server refuses does.
func (tx *faultTx) Commit(ctx context.Context) error {
	if fail, _ := tx.f.send(stmtCommit, "COMMIT"); fail {
		_ = tx.Rollback(ctx)
		return errFault
	}
	return tx.Tx.Commit(ctx)
}

func (tx *faultTx) SendBatch(ctx context.Context, b *pgx.Batch) pgx.BatchResults {
	failSend, failRead := tx.f.send(stmtBatch, "BATCH")
	br := tx.Tx.SendBatch(ctx, b)
	if !failSend && !failRead {
		return br
	}
	return &faultBatch{BatchResults: br, f: tx.f, atClose: failRead}
}

// faultBatch fails the batch's first result or, atClose, its Close.
type faultBatch struct {
	pgx.BatchResults
	f       *faultSet
	atClose bool
}

func (b *faultBatch) Exec() (pgconn.CommandTag, error) {
	if !b.atClose {
		return pgconn.CommandTag{}, errFault
	}
	return b.BatchResults.Exec()
}

func (b *faultBatch) Close() error {
	err := b.BatchResults.Close()
	if b.atClose {
		b.f.fire()
		return errFault
	}
	return err
}

// faultRows fails reading the first row.
type faultRows struct {
	pgx.Rows
	f *faultSet
}

func (r *faultRows) Scan(...any) error {
	r.f.fire()
	return errFault
}

type errRow struct{}

func (errRow) Scan(...any) error { return errFault }

// failEachStatement runs op once for each statement it sends, failing that
// statement, and then once with nothing failing. A query's or a batch's
// results are failed in a run of their own. Each failed run must return an
// error wrapping errFault and, when atomic, leave every table as it was; the
// run with nothing failing must succeed. op is given the run's number, to name
// what it creates uniquely. It returns how many statements of each kind it
// failed.
func failEachStatement(t *testing.T, p *Pool, f *faultSet, atomic bool, op func(run int) error) map[string]int {
	t.Helper()
	return failEachStatementExcept(t, p, f, atomic, nil, op)
}

// failEachStatementExcept is failEachStatement for an op that deliberately
// carries on when a statement whose SQL contains one of besteffort fails: such
// a run may succeed, and its writes are not checked.
func failEachStatementExcept(t *testing.T, p *Pool, f *faultSet, atomic bool, besteffort []string, op func(run int) error) map[string]int {
	t.Helper()
	failed := map[string]int{}
	snapshot := contents(t, p)
	run := 0
	try := func(nth int, read bool) shot {
		run++
		var before string
		if atomic {
			before = snapshot()
		}
		f.arm(nth, read)
		err := op(run)
		s := f.disarm()
		what := fmt.Sprintf("statement %d (%s %s, read %v)", nth, s.kind, oneLine(s.sql), read)
		if s.kind == "" {
			if err != nil {
				t.Errorf("run %d with nothing failing = %v", run, err)
			}
			return s
		}
		if !s.fired {
			return s // a read fault on a query that returned no rows
		}
		if read {
			failed[s.kind+" read"]++
		} else {
			failed[s.kind]++
		}
		switch {
		case err == nil && slices.ContainsFunc(besteffort, func(frag string) bool { return strings.Contains(s.sql, frag) }):
			// A failure the op carries on past.
		case !errors.Is(err, errFault):
			t.Errorf("failing %s = %v, want the fault", what, err)
		case atomic && snapshot() != before:
			t.Errorf("failing %s left a partial write", what)
		}
		return s
	}
	for nth := 1; ; nth++ {
		if nth > 200 {
			t.Fatal("op sent over 200 statements")
		}
		s := try(nth, false)
		if s.kind == "" {
			return failed
		}
		if s.kind == stmtQuery || s.kind == stmtBatch {
			try(nth, true)
		}
	}
}

// contents returns a digest of every table in the harness schema, read past
// any fault hook.
func contents(t *testing.T, p *Pool) func() string {
	t.Helper()
	ctx := context.Background()
	rows, err := p.Pool.Query(ctx, `SELECT table_name FROM information_schema.tables
		WHERE table_schema = 'harness' AND table_type = 'BASE TABLE' ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	parts := make([]string, len(tables))
	for i, name := range tables {
		parts[i] = fmt.Sprintf(`SELECT '%s:' || t::text AS r FROM harness.%s t`,
			strings.ReplaceAll(name, "'", "''"), pgx.Identifier{name}.Sanitize())
	}
	q := `SELECT coalesce(md5(string_agg(r, E'\n' ORDER BY r)), '') FROM (` + strings.Join(parts, " UNION ALL ") + `) s`
	return func() string {
		var sum string
		if err := p.Pool.QueryRow(ctx, q).Scan(&sum); err != nil {
			t.Fatal(err)
		}
		return sum
	}
}

func oneLine(sql string) string {
	s := strings.Join(strings.Fields(sql), " ")
	if len(s) > 80 {
		s = s[:80] + "…"
	}
	return s
}
