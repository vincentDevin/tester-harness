package postgres

import (
	"context"
	"testing"
)

// covbClosedPool returns a migrated pool that has already been closed, so
// every query on it fails; used to reach the query-error branches.
func covbClosedPool(t *testing.T) *Pool {
	t.Helper()
	pool := newTestPool(t)
	pool.Close()
	return pool
}

// covbEngagement starts an engagement on a fresh database and returns the
// pool, the store and the engagement.
func covbEngagement(t *testing.T, name string) (*Pool, *Engagements, Engagement) {
	t.Helper()
	pool := newTestPool(t)
	store := NewEngagements(pool)
	store.SetTargets(NewTargets(pool))
	eng, err := store.Start(context.Background(), Engagement{Name: name, Target: name + ".example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatalf("Start engagement: %v", err)
	}
	return pool, store, eng
}

// covbApproval inserts a bare approval request for the engagement.
func covbApproval(t *testing.T, pool *Pool, engagementID int64) int64 {
	t.Helper()
	var id int64
	err := pool.QueryRow(context.Background(), `
		INSERT INTO harness.approval_requests (engagement_id, tool_name, reason, status, decided_at, expires_at)
		VALUES ($1, 'payload', 'test', 'approved', now(), now() + interval '1 hour')
		RETURNING id`, engagementID).Scan(&id)
	if err != nil {
		t.Fatalf("seed approval: %v", err)
	}
	return id
}

// covbFailOn installs a trigger that raises on the given statement shape so a
// later write inside a larger operation fails. spec is the part of CREATE
// TRIGGER after the trigger name, e.g.
// "BEFORE UPDATE ON harness.engagements FOR EACH ROW".
func covbFailOn(t *testing.T, pool *Pool, spec string) {
	t.Helper()
	ctx := context.Background()
	if _, err := pool.Exec(ctx, `CREATE OR REPLACE FUNCTION harness.covb_fail() RETURNS trigger LANGUAGE plpgsql AS
		$$ BEGIN RAISE EXCEPTION 'forced failure'; END $$`); err != nil {
		t.Fatalf("create trigger function: %v", err)
	}
	if _, err := pool.Exec(ctx, `CREATE TRIGGER covb_fail_trg `+spec+` EXECUTE FUNCTION harness.covb_fail()`); err != nil {
		t.Fatalf("create trigger: %v", err)
	}
}
