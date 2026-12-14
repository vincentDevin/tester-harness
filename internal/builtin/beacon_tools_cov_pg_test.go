package builtin

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"

	"tester-harness/internal/artifactledger"
	"tester-harness/internal/beacontest"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/testkit/pgtest"
)

type beaconToolsRunner struct {
	mu         sync.Mutex
	cmds       []string
	deployErr  error
	stillThere bool
}

func (r *beaconToolsRunner) run(_ context.Context, _ string, cmd string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cmds = append(r.cmds, cmd)
	if r.deployErr != nil && len(r.cmds) == 1 {
		return "", r.deployErr
	}
	if r.stillThere {
		return "1", nil
	}
	return "0", nil
}

type beaconToolsFixture struct {
	srv       *mcp.Server
	pool      *pgdb.Pool
	engs      *pgdb.Engagements
	authz     *pgdb.Authorizations
	approvals *pgdb.Approvals
	runner    *beaconToolsRunner
	deps      beaconDeps
}

func newBeaconToolsFixture(t *testing.T) beaconToolsFixture {
	return newBeaconToolsFixtureWith(t, true)
}

// newBeaconToolsFixtureWith builds the fixture. When autoApprove is set, a
// background operator approves every pending request, so deploy (which is held
// for operator approval) proceeds; with it false, deploy is refused for want of
// an approval queue.
func newBeaconToolsFixtureWith(t *testing.T, autoApprove bool) beaconToolsFixture {
	t.Helper()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatalf("postgres.New: %v", err)
	}
	t.Cleanup(pool.Close)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	f := beaconToolsFixture{pool: pool, engs: engs, authz: pgdb.NewAuthorizations(pool), runner: &beaconToolsRunner{}}
	f.srv = mcp.NewServer(zap.NewNop())
	beaconEngine := beacontest.New(pgdb.NewPersistenceTests(pool), f.runner.run, nil)
	beaconEngine.SetLedger(artifactledger.NewService(pgdb.NewCreatedArtifacts(pool), artifactledger.Runner(f.runner.run), nil))
	f.deps = beaconDeps{
		server:      f.srv,
		engine:      beaconEngine,
		engagements: engs,
		authz:       f.authz,
		sandboxes:   map[string]sandbox.Config{"lab-box": {}},
		logger:      zap.NewNop(),
	}
	if autoApprove {
		f.approvals = pgdb.NewApprovals(pool)
		f.deps.approvals = f.approvals
		f.startAutoApprover(t)
	}
	registerBeaconTools(f.deps)
	return f
}

// startAutoApprover answers every pending approval request until the test ends,
// standing in for the operator at the inbox.
func (f beaconToolsFixture) startAutoApprover(t *testing.T) {
	t.Helper()
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	go func() {
		for {
			select {
			case <-done:
				return
			default:
			}
			reqs, err := f.approvals.List(context.Background(), pgdb.ApprovalPending, 0, 50)
			if err == nil {
				for _, r := range reqs {
					_, _ = f.approvals.Decide(context.Background(), r.ID, true, "test-operator", "auto")
				}
			}
			time.Sleep(15 * time.Millisecond)
		}
	}()
}

// engagement starts an engagement, optionally citing an authorization valid in [from, until].
func (f beaconToolsFixture) engagement(t *testing.T, name string, withAuth bool, from, until *time.Time) context.Context {
	t.Helper()
	ctx := context.Background()
	eng, err := f.engs.Start(ctx, pgdb.Engagement{Name: name, Target: name + ".example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if withAuth {
		auth, _, err := f.authz.Create(ctx, pgdb.CreateAuthorizationInput{
			Title: "letter " + name, ClientName: "Example Corp", Document: []byte("doc " + name),
			ValidFrom: from, ValidUntil: until, AttestedBy: "operator",
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := f.engs.SetAuthorization(ctx, eng.ID, auth.ID, nil); err != nil {
			t.Fatal(err)
		}
	}
	bound, err := sandbox.BindEngagement(ctx, eng.ID, "", eng.Target, []byte(`{}`), sandbox.EngagementState{})
	if err != nil {
		t.Fatal(err)
	}
	return bound
}

func (f beaconToolsFixture) call(t *testing.T, ctx context.Context, tool string, args map[string]interface{}) (string, bool) {
	t.Helper()
	res, _, err := f.srv.CallTool(ctx, tool, args)
	if err != nil {
		t.Fatalf("%s: %v", tool, err)
	}
	return res.Content[0].Text, res.IsError
}

func TestBeaconToolsSkippedWithoutEngine(t *testing.T) {
	t.Parallel()
	srv := mcp.NewServer(zap.NewNop())
	registerBeaconTools(beaconDeps{server: srv, logger: zap.NewNop()})
	if _, _, err := srv.CallTool(context.Background(), "beacon_test_status", nil); err == nil {
		t.Fatal("beacon tools must not register without an engine")
	}
}

func TestBeaconTechniquesListsCatalog(t *testing.T) {
	t.Parallel()
	f := newBeaconToolsFixture(t)
	text, isErr := f.call(t, context.Background(), "beacon_test_techniques", nil)
	if isErr || !strings.Contains(text, "linux-cron-beacon") || !strings.Contains(text, "```json") {
		t.Fatalf("techniques = %q (err=%v)", text, isErr)
	}
}

func TestBeaconDeployRefusals(t *testing.T) {
	t.Parallel()
	f := newBeaconToolsFixture(t)
	args := map[string]interface{}{"box": "lab-box", "technique": "linux-cron-beacon", "listener": "https://oast.example.com/x"}

	if text, isErr := f.call(t, context.Background(), "beacon_test_deploy", args); !isErr || !strings.Contains(text, "No active engagement") {
		t.Errorf("unbound deploy = %q", text)
	}
	noAuth := f.engagement(t, "noauth", false, nil, nil)
	if text, isErr := f.call(t, noAuth, "beacon_test_deploy", args); !isErr || !strings.Contains(text, "cites no signed authorization") {
		t.Errorf("no authorization = %q", text)
	}
	past := time.Now().Add(-48 * time.Hour)
	expiredEnd := time.Now().Add(-24 * time.Hour)
	expired := f.engagement(t, "expired", true, &past, &expiredEnd)
	if text, isErr := f.call(t, expired, "beacon_test_deploy", args); !isErr || !strings.Contains(text, "expired") {
		t.Errorf("expired authorization = %q", text)
	}
	if len(f.runner.cmds) != 0 {
		t.Errorf("refused deploys ran commands: %v", f.runner.cmds)
	}

	ok := f.engagement(t, "ok", true, nil, nil)
	bad := map[string]interface{}{"box": "elsewhere", "technique": "linux-cron-beacon"}
	if text, isErr := f.call(t, ok, "beacon_test_deploy", bad); !isErr || !strings.Contains(text, `Unknown box "elsewhere"`) || !strings.Contains(text, "lab-box") {
		t.Errorf("unknown box = %q", text)
	}
	noListener := map[string]interface{}{"box": "lab-box", "technique": "linux-cron-beacon"}
	if text, isErr := f.call(t, ok, "beacon_test_deploy", noListener); !isErr || !strings.Contains(text, "Listener rejected") {
		t.Errorf("missing listener = %q", text)
	}
	badListener := map[string]interface{}{"box": "lab-box", "technique": "linux-cron-beacon", "listener": "http://h/;reboot"}
	if text, isErr := f.call(t, ok, "beacon_test_deploy", badListener); !isErr || !strings.Contains(text, "Listener rejected") {
		t.Errorf("hostile listener = %q", text)
	}
	unknownTech := map[string]interface{}{"box": "lab-box", "technique": "nope", "listener": "https://oast.example.com/x"}
	if text, isErr := f.call(t, ok, "beacon_test_deploy", unknownTech); !isErr || !strings.Contains(text, "Unknown technique") {
		t.Errorf("unknown technique = %q", text)
	}
	wrongOS := map[string]interface{}{"box": "lab-box", "technique": "windows-run-key", "listener": "https://oast.example.com/x"}
	if text, isErr := f.call(t, ok, "beacon_test_deploy", wrongOS); !isErr || !strings.Contains(text, "windows") || !strings.Contains(text, "linux") {
		t.Errorf("OS mismatch = %q", text)
	}
	if len(f.runner.cmds) != 0 {
		t.Errorf("refused deploys ran commands: %v", f.runner.cmds)
	}
}

func TestBeaconDeployRequiresApproval(t *testing.T) {
	t.Parallel()
	f := newBeaconToolsFixtureWith(t, false) // no approval queue
	ctx := f.engagement(t, "noapprove", true, nil, nil)
	text, isErr := f.call(t, ctx, "beacon_test_deploy", map[string]interface{}{
		"box": "lab-box", "technique": "linux-cron-beacon", "listener": "https://oast.example.com/x",
	})
	if !isErr || !strings.Contains(text, "operator approval is required") {
		t.Errorf("deploy without approval queue = %q", text)
	}
	if len(f.runner.cmds) != 0 {
		t.Errorf("an unapproved deploy ran commands: %v", f.runner.cmds)
	}
}

func TestBeaconTeardownForeignEngagement(t *testing.T) {
	t.Parallel()
	f := newBeaconToolsFixture(t)
	owner := f.engagement(t, "owner", true, nil, nil)
	if _, isErr := f.call(t, owner, "beacon_test_deploy", map[string]interface{}{
		"box": "lab-box", "technique": "linux-cron-beacon", "listener": "https://oast.example.com/x",
	}); isErr {
		t.Fatal("deploy failed")
	}
	// A second engagement must not be able to tear down the first's test.
	other := f.engagement(t, "other", true, nil, nil)
	if text, isErr := f.call(t, other, "beacon_test_teardown", map[string]interface{}{"test_id": float64(1)}); !isErr || !strings.Contains(text, "No test #1 for this engagement") {
		t.Errorf("foreign teardown = %q", text)
	}
}

func TestBeaconDeployStatusTeardownLifecycle(t *testing.T) {
	t.Parallel()
	f := newBeaconToolsFixture(t)
	ctx := f.engagement(t, "life", true, nil, nil)

	if text, isErr := f.call(t, ctx, "beacon_test_status", nil); isErr || !strings.Contains(text, "No persistence/beacon tests") {
		t.Errorf("empty status = %q", text)
	}
	text, isErr := f.call(t, ctx, "beacon_test_deploy", map[string]interface{}{
		"box": "lab-box", "technique": "linux-cron-beacon", "listener": "https://oast.example.com/x", "target": "web01", "ttl_minutes": float64(5),
	})
	if isErr || !strings.Contains(text, "Deployed persistence test #1") || !strings.Contains(text, "T1053.003") {
		t.Fatalf("deploy = %q (err=%v)", text, isErr)
	}
	if text, _ := f.call(t, ctx, "beacon_test_status", nil); !strings.Contains(text, "deployed") || !strings.Contains(text, "linux-cron-beacon") {
		t.Errorf("status = %q", text)
	}

	if text, isErr := f.call(t, ctx, "beacon_test_teardown", map[string]interface{}{}); !isErr || !strings.Contains(text, "test_id is required") {
		t.Errorf("teardown without id = %q", text)
	}
	if text, isErr := f.call(t, ctx, "beacon_test_teardown", map[string]interface{}{"test_id": float64(999)}); !isErr || !strings.Contains(text, "Teardown reported a problem") {
		t.Errorf("teardown unknown = %q", text)
	}
	text, isErr = f.call(t, ctx, "beacon_test_teardown", map[string]interface{}{"test_id": float64(1)})
	if isErr || !strings.Contains(text, "Test #1 torn down (torn_down)") {
		t.Errorf("teardown = %q (err=%v)", text, isErr)
	}
}

func TestBeaconStatusUnboundAndFailedTeardown(t *testing.T) {
	t.Parallel()
	f := newBeaconToolsFixture(t)
	if text, isErr := f.call(t, context.Background(), "beacon_test_status", nil); !isErr || !strings.Contains(text, "No active engagement") {
		t.Errorf("unbound status = %q", text)
	}
	ctx := f.engagement(t, "fail", true, nil, nil)
	if _, isErr := f.call(t, ctx, "beacon_test_deploy", map[string]interface{}{
		"box": "lab-box", "technique": "linux-cron-beacon", "listener": "https://oast.example.com/x",
	}); isErr {
		t.Fatal("deploy failed")
	}
	f.runner.mu.Lock()
	f.runner.stillThere = true
	f.runner.mu.Unlock()
	if text, isErr := f.call(t, ctx, "beacon_test_teardown", map[string]interface{}{"test_id": float64(1)}); !isErr || !strings.Contains(text, "manual cleanup") {
		t.Errorf("incomplete teardown = %q", text)
	}
	if text, _ := f.call(t, ctx, "beacon_test_status", nil); !strings.Contains(text, "failed") || !strings.Contains(text, "! teardown incomplete") {
		t.Errorf("status after failed teardown = %q", text)
	}
}

func TestBeaconDeployRunnerFailureIsReported(t *testing.T) {
	t.Parallel()
	f := newBeaconToolsFixture(t)
	f.runner.deployErr = errors.New("ssh refused")
	ctx := f.engagement(t, "deployfail", true, nil, nil)
	text, isErr := f.call(t, ctx, "beacon_test_deploy", map[string]interface{}{
		"box": "lab-box", "technique": "linux-cron-beacon", "listener": "https://oast.example.com/x",
	})
	if !isErr || !strings.Contains(text, "auto-cleaned") || !strings.Contains(text, "ssh refused") {
		t.Errorf("deploy failure = %q", text)
	}
}

func TestBeaconAuthorizedWithoutStores(t *testing.T) {
	t.Parallel()
	if why := (beaconDeps{}).authorized(context.Background(), 1); !strings.Contains(why, "Postgres is not configured") {
		t.Errorf("authorized without stores = %q", why)
	}
	f := newBeaconToolsFixture(t)
	if why := f.deps.authorized(context.Background(), 424242); !strings.Contains(why, "could not be loaded") {
		t.Errorf("authorized for unknown engagement = %q", why)
	}
}
