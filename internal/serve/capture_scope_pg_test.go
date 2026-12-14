package serve

import (
	"context"
	"testing"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/testkit/pgtest"
)

// An engagement's captured traffic is kept for its scope and target, never
// for the operator's hosts; capture follows the RoE in force (none here).
func TestEngagementCaptureScope(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "capture-scope", Target: "https://app.example.com/",
		Scope: []byte(`{"hostnames":["api.example.com"],"cidrs":["198.51.100.0/24"]}`)})
	if err != nil {
		t.Fatal(err)
	}
	scope, captures, err := engagementCapture(engs)(ctx, eng.ID)
	if err != nil || captures {
		t.Fatalf("capture = %v, %v", captures, err)
	}
	for host, want := range map[string]bool{
		"app.example.com": true, "api.example.com": true, "198.51.100.9": true,
		"crt.sh": false, "203.0.113.1": false,
	} {
		if scope.Allows(host) != want {
			t.Errorf("Allows(%q) = %v", host, !want)
		}
	}
	if _, _, err := engagementCapture(engs)(ctx, 1<<40); err == nil {
		t.Error("an unknown engagement was read")
	}
	if _, err := pool.Exec(ctx, `UPDATE harness.engagements SET scope = '{"cidrs": 5}' WHERE id = $1`, eng.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := engagementCapture(engs)(ctx, eng.ID); err == nil {
		t.Error("a scope that does not parse was used")
	}
}
