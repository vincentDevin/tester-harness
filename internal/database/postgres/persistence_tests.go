package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// PersistenceTest is one self-cleaning persistence/beacon detection test. The
// teardown command is recorded at creation (before deploy) and expires_at is a
// hard deadline the reaper enforces, so an artifact is never left on a target.
type PersistenceTest struct {
	ID           int64
	EngagementID int64
	Box          string
	Target       string
	TechniqueID  string
	ATTCK        string
	Kind         string
	Marker       string
	TeardownCmd  string
	VerifyCmd    string
	// DeployCmd, Interpreter and Files record what the test runs and writes on
	// its box: the rendered deploy command, the interpreter it runs under, and
	// the files the technique writes, with $HOME unexpanded.
	DeployCmd   string
	Interpreter string
	Files       []string
	Status      string
	DeployedAt  *time.Time
	ExpiresAt   time.Time
	ProvenAt    *time.Time
	TornDownAt  *time.Time
	Note        string
	CreatedAt   time.Time
}

type PersistenceTests struct {
	pool *Pool
}

func NewPersistenceTests(pool *Pool) *PersistenceTests {
	if pool == nil {
		return nil
	}
	return &PersistenceTests{pool: pool}
}

const persistenceTestCols = `id, engagement_id, box, target, technique_id, attck, kind, marker,
	teardown_cmd, verify_cmd, status, deployed_at, expires_at, proven_at, torn_down_at, note, created_at,
	deploy_cmd, interpreter, files`

func scanPersistenceTest(row pgx.Row, out *PersistenceTest) error {
	return row.Scan(&out.ID, &out.EngagementID, &out.Box, &out.Target, &out.TechniqueID,
		&out.ATTCK, &out.Kind, &out.Marker, &out.TeardownCmd, &out.VerifyCmd, &out.Status,
		&out.DeployedAt, &out.ExpiresAt, &out.ProvenAt, &out.TornDownAt, &out.Note, &out.CreatedAt,
		&out.DeployCmd, &out.Interpreter, &out.Files)
}

// Create inserts a test row (status pending) with its teardown command and hard
// deadline already set — the row exists before the artifact is deployed.
func (s *PersistenceTests) Create(ctx context.Context, in PersistenceTest) (PersistenceTest, error) {
	if in.Status == "" {
		in.Status = "pending"
	}
	q := `INSERT INTO harness.persistence_tests
		(engagement_id, box, target, technique_id, attck, kind, marker, teardown_cmd, verify_cmd, status, expires_at, note,
		 deploy_cmd, interpreter, files)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
		RETURNING ` + persistenceTestCols
	var out PersistenceTest
	err := scanPersistenceTest(s.pool.QueryRow(ctx, q,
		in.EngagementID, in.Box, in.Target, in.TechniqueID, in.ATTCK, in.Kind, in.Marker,
		in.TeardownCmd, in.VerifyCmd, in.Status, in.ExpiresAt, in.Note, in.DeployCmd, in.Interpreter, nonNil(in.Files)), &out)
	if err != nil {
		return PersistenceTest{}, fmt.Errorf("create persistence test: %w", err)
	}
	return out, nil
}

func (s *PersistenceTests) Get(ctx context.Context, id int64) (PersistenceTest, error) {
	var out PersistenceTest
	err := scanPersistenceTest(s.pool.QueryRow(ctx,
		`SELECT `+persistenceTestCols+` FROM harness.persistence_tests WHERE id = $1`, id), &out)
	if errors.Is(err, pgx.ErrNoRows) {
		return PersistenceTest{}, err
	}
	if err != nil {
		return PersistenceTest{}, fmt.Errorf("get persistence test %d: %w", id, err)
	}
	return out, nil
}

func (s *PersistenceTests) query(ctx context.Context, q string, args ...any) ([]PersistenceTest, error) {
	return collect(ctx, s.pool, "list persistence tests", func(r pgx.Row) (t PersistenceTest, err error) {
		err = scanPersistenceTest(r, &t)
		return t, err
	}, q, args...)
}

func (s *PersistenceTests) ListByEngagement(ctx context.Context, engagementID int64) ([]PersistenceTest, error) {
	return s.query(ctx,
		`SELECT `+persistenceTestCols+` FROM harness.persistence_tests
		 WHERE engagement_id = $1 ORDER BY created_at DESC`, engagementID)
}

// ListLive returns every test that is not yet torn down, across all engagements —
// used to resume reaping after a restart.
func (s *PersistenceTests) ListLive(ctx context.Context) ([]PersistenceTest, error) {
	return s.query(ctx,
		`SELECT `+persistenceTestCols+` FROM harness.persistence_tests
		 WHERE status IN ('pending','deployed','proven') ORDER BY expires_at ASC`)
}

// ListExpired returns live tests whose hard deadline has passed — the reaper's queue.
func (s *PersistenceTests) ListExpired(ctx context.Context, now time.Time) ([]PersistenceTest, error) {
	return s.query(ctx,
		`SELECT `+persistenceTestCols+` FROM harness.persistence_tests
		 WHERE status IN ('pending','deployed','proven') AND expires_at <= $1
		 ORDER BY expires_at ASC`, now)
}

func (s *PersistenceTests) MarkDeployed(ctx context.Context, id int64, at time.Time) error {
	var (
		engID              int64
		attckID, box, mark string
		deployedAt         time.Time
	)
	err := s.pool.QueryRow(ctx,
		`UPDATE harness.persistence_tests SET status='deployed', deployed_at=$2 WHERE id=$1
		 RETURNING engagement_id, COALESCE(attck,''), COALESCE(box,''), COALESCE(marker,''), deployed_at`,
		id, at).Scan(&engID, &attckID, &box, &mark, &deployedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("persistence test %d not found", id)
		}
		return fmt.Errorf("update persistence test %d: %w", id, err)
	}
	// A deployed beacon/persistence test is a technique observation, so it is
	// adjudicable and appears in the coverage grid.
	if _, err := upsertObservation(ctx, s.pool, ObserveInput{
		EngagementID:     engID,
		Kind:             ObservationKindBeaconTest,
		RefID:            id,
		ATTCKTechniqueID: attckID,
		Asset:            box,
		Marker:           mark,
		StartedAt:        deployedAt,
	}); err != nil {
		return fmt.Errorf("mark persistence test %d deployed: observation: %w", id, err)
	}
	return nil
}

func (s *PersistenceTests) MarkProven(ctx context.Context, id int64, at time.Time) error {
	return s.exec(ctx, id,
		`UPDATE harness.persistence_tests SET status='proven', proven_at=$2 WHERE id=$1`, id, at)
}

// MarkTornDown records cleanup. status is 'torn_down' (operator/proof-driven) or
// 'reaped' (deadline-driven).
func (s *PersistenceTests) MarkTornDown(ctx context.Context, id int64, status string, at time.Time) error {
	if status != "torn_down" && status != "reaped" {
		return fmt.Errorf("invalid teardown status %q", status)
	}
	return s.exec(ctx, id,
		`UPDATE harness.persistence_tests SET status=$3, torn_down_at=$2 WHERE id=$1`, id, at, status)
}

func (s *PersistenceTests) MarkFailed(ctx context.Context, id int64, note string) error {
	return s.exec(ctx, id,
		`UPDATE harness.persistence_tests SET status='failed', note=$2 WHERE id=$1`, id, note)
}

func (s *PersistenceTests) exec(ctx context.Context, id int64, q string, args ...any) error {
	cmd, err := s.pool.Exec(ctx, q, args...)
	if err != nil {
		return fmt.Errorf("update persistence test %d: %w", id, err)
	}
	if cmd.RowsAffected() == 0 {
		return fmt.Errorf("persistence test %d not found", id)
	}
	return nil
}
