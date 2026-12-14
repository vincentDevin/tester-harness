package serve

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/testkit/pgtest"
)

func testSandboxes(t *testing.T, hosts ...string) (*engagementSandboxes, string, *observer.ObservedLogs) {
	t.Helper()
	base, state := fakeDocker(t)
	core, logs := observer.New(zap.InfoLevel)
	s := &engagementSandboxes{base: base, log: zap.New(core), egressHosts: hosts}
	return s, state, logs
}

func bound(t *testing.T, id int64, planned bool) context.Context {
	t.Helper()
	scope := []byte(`{"hostnames":["app.example.com"],"cidrs":["198.51.100.0/24"]}`)
	ctx, err := sandbox.BindEngagement(context.Background(), id, "", "app.example.com", scope, sandbox.EngagementState{Planned: planned})
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}

func TestEgressPolicyPerState(t *testing.T) {
	t.Parallel()
	hosts := []string{"crt.sh"}

	none := egressPolicy(context.Background(), hosts)
	if len(none.CIDRs) != 0 || !slices.Equal(none.Hosts, hosts) {
		t.Errorf("no engagement: policy = %+v, want only the operator hosts", none)
	}
	if p := egressPolicy(context.Background(), nil); len(p.Hosts) != 0 || len(p.CIDRs) != 0 {
		t.Errorf("no engagement, no operator hosts: policy = %+v, want empty", p)
	}

	planned := egressPolicy(bound(t, 3, true), hosts)
	if len(planned.CIDRs) != 0 || !slices.Equal(planned.Hosts, hosts) {
		t.Errorf("planned: policy = %+v, want only the operator hosts", planned)
	}

	signed := egressPolicy(bound(t, 3, false), hosts)
	if !slices.Contains(signed.CIDRs, "198.51.100.0/24") ||
		!slices.Contains(signed.Hosts, "app.example.com") || !slices.Contains(signed.Hosts, "crt.sh") {
		t.Errorf("signed: policy = %+v, want scope, target and operator hosts", signed)
	}
}

func TestSplitList(t *testing.T) {
	t.Parallel()
	if got := splitList(" a.example.com, ,b.example.com,"); !slices.Equal(got, []string{"a.example.com", "b.example.com"}) {
		t.Errorf("splitList = %q", got)
	}
	if got := splitList(""); len(got) != 0 {
		t.Errorf("splitList(empty) = %q, want none", got)
	}
}

func TestNewEngagementSandboxesTransports(t *testing.T) {
	t.Parallel()
	log := zap.NewNop()
	for name, base := range map[string]sandbox.Config{
		"disabled": {},
		"ssh":      {Enabled: true, Transport: sandbox.TransportSSH},
		"local":    {Transport: sandbox.TransportLocal},
	} {
		if s := newEngagementSandboxes(base, log); s != nil {
			t.Errorf("%s transport shares one sandbox, got per-engagement manager", name)
		}
	}
	if s := newEngagementSandboxes(sandbox.Config{Enabled: true}, log); s == nil {
		t.Error("docker transport should get per-engagement sandboxes")
	}
	if s := newEngagementSandboxes(sandbox.Config{Enabled: true, DockerHost: "tcp://192.0.2.10:2375"}, log); s == nil {
		t.Error("tcp transport should get per-engagement sandboxes")
	}
}

func TestNewEngagementSandboxesEnv(t *testing.T) {
	// Not parallel: sets process env.
	base := sandbox.Config{Enabled: true}
	core, logs := observer.New(zap.WarnLevel)

	t.Setenv("SANDBOX_PER_ENGAGEMENT", "false")
	if s := newEngagementSandboxes(base, zap.New(core)); s != nil {
		t.Error("SANDBOX_PER_ENGAGEMENT=false should share one sandbox")
	}
	if logs.Len() != 1 {
		t.Errorf("opt-out should warn once, got %d entries", logs.Len())
	}

	t.Setenv("SANDBOX_PER_ENGAGEMENT", "true")
	t.Setenv("SANDBOX_EGRESS_ALLOW_HOSTS", "crt.sh, web.archive.org")
	s := newEngagementSandboxes(base, zap.NewNop())
	if s == nil || !slices.Equal(s.egressHosts, []string{"crt.sh", "web.archive.org"}) {
		t.Fatalf("egress hosts not read from env: %+v", s)
	}
}

func TestManagerResolvesSharedSandboxImage(t *testing.T) {
	t.Parallel()
	s, state, logs := testSandboxes(t)
	if s.built() != nil {
		t.Fatal("manager must not exist before first use")
	}

	if _, err := s.manager(context.Background()); err == nil || !strings.Contains(err.Error(), "SANDBOX_IMAGE") {
		t.Fatalf("no shared container: err = %v, want a hint to set SANDBOX_IMAGE", err)
	}
	if s.built() != nil {
		t.Fatal("a failed build must not be cached")
	}

	fakeDockerSet(t, state, "image", "sandbox-image:test\n")
	m, err := s.manager(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := s.manager(context.Background()); again != m || s.built() != m {
		t.Error("manager should be built once and reused")
	}
	if got := callsMatching(fakeDockerCalls(t, state), "inspect -f {{.Config.Image}} shared-sandbox"); len(got) != 2 {
		t.Errorf("shared container inspected %d times, want 2 (one failed, one resolved)", len(got))
	}
	if logs.FilterMessage("Per-engagement sandboxes enabled").Len() != 1 {
		t.Error("enabling per-engagement sandboxes should be logged once")
	}
}

func TestManagerEnvConfig(t *testing.T) {
	// Not parallel: sets process env.
	s, state, logs := testSandboxes(t)
	t.Setenv("SANDBOX_IMAGE", " kali:test ")
	t.Setenv("SANDBOX_EGRESS", "false")
	t.Setenv("SANDBOX_READ_ONLY", "false")
	t.Setenv("SANDBOX_MEMORY", "1g")
	t.Setenv("SANDBOX_PIDS_LIMIT", "99")
	t.Setenv("SANDBOX_SECURITY_OPT", "apparmor=unconfined")

	ctx := bound(t, 4, false)
	router := s.router()
	if _, err := router(ctx, 4, true); err != nil {
		t.Fatal(err)
	}
	calls := fakeDockerCalls(t, state)
	if len(callsMatching(calls, "inspect -f {{.Config.Image}}")) != 0 {
		t.Error("SANDBOX_IMAGE should skip the shared container lookup")
	}
	run := strings.Join(callsMatching(calls, "run -d --name th-eng-4"), "")
	for _, want := range []string{"kali:test sleep infinity", "--memory 1g", "--pids-limit 99", "--security-opt apparmor=unconfined"} {
		if !strings.Contains(run, want) {
			t.Errorf("run args %q missing %q", run, want)
		}
	}
	if strings.Contains(run, "--read-only") {
		t.Error("SANDBOX_READ_ONLY=false should not mount read-only")
	}
	if len(callsMatching(calls, "-egress")) != 0 || len(callsMatching(calls, "macvlan")) != 0 {
		t.Error("SANDBOX_EGRESS=false should not start a gateway")
	}
	if logs.FilterMessageSnippet("SANDBOX_EGRESS=false").Len() != 1 {
		t.Error("disabling egress should warn")
	}
}

func TestRouterPassThrough(t *testing.T) {
	t.Parallel()
	s, state, _ := testSandboxes(t)
	router := s.router()
	type key struct{}
	ctx := context.WithValue(context.Background(), key{}, 1)

	got, err := router(ctx, 0, true)
	if err != nil || got != ctx {
		t.Errorf("no engagement: ctx changed or error %v", err)
	}
	explicit := sandbox.WithConfig(ctx, sandbox.Config{ContainerName: "zone-a"})
	got, err = router(explicit, 5, true)
	if err != nil || got != explicit {
		t.Errorf("explicit per-call sandbox must win: err=%v", err)
	}
	// Control-plane call with no usable manager attaches nothing.
	got, err = router(ctx, 5, false)
	if err != nil || got != ctx {
		t.Errorf("control-plane call without a manager: err=%v", err)
	}
	// Executing call with no usable manager is refused, not run in the shared box.
	if _, err = router(ctx, 5, true); err == nil || !strings.Contains(err.Error(), "engagement 5 runs in its own sandbox") {
		t.Errorf("exec without a manager: err = %v", err)
	}

	fakeDockerSet(t, state, "image", "img")
	got, err = router(ctx, 5, false)
	if err != nil || got != ctx {
		t.Errorf("control-plane call before the sandbox exists must not create it: err=%v", err)
	}
	if len(callsMatching(fakeDockerCalls(t, state), "run -d")) != 0 {
		t.Error("control-plane call created a container")
	}
}

func TestRouterCreatesPerEngagementSandbox(t *testing.T) {
	t.Parallel()
	s, state, _ := testSandboxes(t, "crt.sh")
	fakeDockerSet(t, state, "image", "img")
	router := s.router()

	ctx, err := router(bound(t, 7, false), 7, true)
	if err != nil {
		t.Fatalf("%v\n%s", err, strings.Join(fakeDockerCalls(t, state), "\n"))
	}
	cfg, ok := sandbox.ConfigFromContext(ctx)
	if !ok || cfg.ContainerName != "th-eng-7" || !cfg.Enabled {
		t.Fatalf("routed config = %+v (%v), want the engagement container", cfg, ok)
	}
	calls := fakeDockerCalls(t, state)
	gw := strings.Join(callsMatching(calls, "create --name th-eng-7-egress"), "")
	for _, want := range []string{"EGRESS_ALLOW_HOSTS=app.example.com,crt.sh", "EGRESS_ALLOW_CIDRS=198.51.100.0/24"} {
		if !strings.Contains(gw, want) {
			t.Errorf("signed gateway args %q missing %q", gw, want)
		}
	}

	// Control-plane calls now attach to the running sandbox.
	ctx, err = router(context.Background(), 7, false)
	if err != nil {
		t.Fatal(err)
	}
	if cfg, ok := sandbox.ConfigFromContext(ctx); !ok || cfg.ContainerName != "th-eng-7" {
		t.Errorf("control-plane config = %+v (%v)", cfg, ok)
	}
	if running := s.built().Running(); !slices.Equal(running, []int64{7}) {
		t.Errorf("running = %v, want [7]", running)
	}
}

func TestRouterPlannedEngagementReachesOnlyOperatorHosts(t *testing.T) {
	t.Parallel()
	s, state, _ := testSandboxes(t, "crt.sh")
	fakeDockerSet(t, state, "image", "img")

	if _, err := s.router()(bound(t, 8, true), 8, true); err != nil {
		t.Fatal(err)
	}
	gw := strings.Join(callsMatching(fakeDockerCalls(t, state), "create --name th-eng-8-egress"), "")
	if !strings.Contains(gw, "EGRESS_ALLOW_HOSTS=crt.sh ") || !strings.Contains(gw, "EGRESS_ALLOW_CIDRS= ") {
		t.Errorf("planned gateway args %q should allow only the operator hosts", gw)
	}
	if strings.Contains(gw, "example.com") || strings.Contains(gw, "198.51.100") {
		t.Errorf("planned gateway args %q leak the target", gw)
	}
}

func TestRouterEnsureFailure(t *testing.T) {
	t.Parallel()
	s, state, _ := testSandboxes(t)
	fakeDockerSet(t, state, "image", "img")
	fakeDockerSet(t, state, "fail", "volume create")

	_, err := s.router()(bound(t, 9, false), 9, true)
	if err == nil || !strings.Contains(err.Error(), "engagement 9 sandbox") {
		t.Fatalf("err = %v, want an engagement sandbox error", err)
	}
	if len(callsMatching(fakeDockerCalls(t, state), "rm -f -v th-eng-9")) == 0 {
		t.Error("a failed create should clean up what it made")
	}
}

func TestReleaseRemovesSandboxAndVolumes(t *testing.T) {
	t.Parallel()
	s, state, logs := testSandboxes(t)
	fakeDockerSet(t, state, "image", "img")
	ctx := bound(t, 6, false)
	if _, err := s.router()(ctx, 6, true); err != nil {
		t.Fatal(err)
	}

	s.release(ctx, 6)
	calls := fakeDockerCalls(t, state)
	if len(callsMatching(calls, "volume rm -f th-eng-6-ws th-eng-6-venv")) != 1 || len(callsMatching(calls, "network rm th-eng-6")) != 1 {
		t.Errorf("release should remove network and volumes: %q", calls)
	}
	if len(s.built().Running()) != 0 {
		t.Error("released engagement still tracked as running")
	}
	if logs.FilterMessage("Removed the finished engagement's sandbox").Len() != 1 {
		t.Error("release should log the removal")
	}

	fakeDockerSet(t, state, "fail", "network rm")
	before := len(logs.All())
	s.release(ctx, 6)
	if logs.FilterMessage("Could not remove the finished engagement's sandbox").Len() != 1 {
		var wrote []string
		for _, e := range logs.All()[before:] {
			wrote = append(wrote, fmt.Sprintf("%s %q %v", e.Level, e.Message, e.ContextMap()))
		}
		t.Errorf("a failed release should warn; it logged %q, and docker saw %q", wrote, fakeDockerCalls(t, state))
	}
}

func TestReleaseWithoutManagerIsNoOp(t *testing.T) {
	t.Parallel()
	s, state, _ := testSandboxes(t)
	s.release(context.Background(), 1)
	s.recycle(context.Background(), 1)
	if len(callsMatching(fakeDockerCalls(t, state), "rm")) != 0 {
		t.Error("no manager: nothing should be removed")
	}
}

func TestRecycleKeepsVolumes(t *testing.T) {
	t.Parallel()
	s, state, logs := testSandboxes(t, "crt.sh")
	fakeDockerSet(t, state, "image", "img")
	router := s.router()
	if _, err := router(bound(t, 5, true), 5, true); err != nil {
		t.Fatal(err)
	}

	s.recycle(context.Background(), 5)
	calls := fakeDockerCalls(t, state)
	if len(callsMatching(calls, "rm -f -v th-eng-5 th-eng-5-egress")) != 1 || len(callsMatching(calls, "network rm th-eng-5")) != 1 {
		t.Errorf("recycle should remove containers and network: %q", calls)
	}
	if len(callsMatching(calls, "volume rm")) != 0 {
		t.Error("recycle must keep the workspace and venv volumes")
	}
	if len(s.built().Running()) != 0 {
		t.Error("recycled engagement must be recreated on its next call")
	}

	// The next call rebuilds under the policy now in force (signed).
	if _, err := router(bound(t, 5, false), 5, true); err != nil {
		t.Fatal(err)
	}
	gws := callsMatching(fakeDockerCalls(t, state), "create --name th-eng-5-egress")
	if len(gws) != 2 || !strings.Contains(gws[0], "EGRESS_ALLOW_CIDRS= ") || !strings.Contains(gws[1], "198.51.100.0/24") {
		t.Errorf("gateway should be rebuilt with the signed policy: %q", gws)
	}

	fakeDockerSet(t, state, "fail", "network rm")
	s.recycle(context.Background(), 5)
	if logs.FilterMessageSnippet("keeps its previous egress policy").Len() != 1 {
		t.Error("a failed recycle should warn")
	}
}

func TestReapRemovesOnlyInactiveEngagements(t *testing.T) {
	t.Parallel()
	dsn := pgtest.Acquire(t)
	ctx := context.Background()
	pool, err := pgdb.New(ctx, dsn, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	engagements := pgdb.NewEngagements(pool)
	engagements.SetTargets(pgdb.NewTargets(pool))
	live, err := engagements.Start(ctx, pgdb.Engagement{Name: "live", Target: "app.example.com"})
	if err != nil {
		t.Fatal(err)
	}

	s, state, logs := testSandboxes(t)
	fakeDockerSet(t, state, "image", "img")
	fakeDockerSet(t, state, "ps", fmt.Sprintf("%d\n9999\n9999\nnot-a-number\n\n", live.ID))

	s.reap(ctx, nil)
	if len(callsMatching(fakeDockerCalls(t, state), "ps -a")) != 0 {
		t.Error("nil engagement store: nothing to judge by, nothing reaped")
	}

	s.reap(ctx, engagements)
	calls := fakeDockerCalls(t, state)
	if len(callsMatching(calls, "volume rm -f th-eng-9999-ws")) != 1 {
		t.Errorf("orphan should be removed once: %q", calls)
	}
	if len(callsMatching(calls, fmt.Sprintf("th-eng-%d-ws", live.ID))) != 0 {
		t.Error("an in-progress engagement's sandbox was reaped")
	}
	if logs.FilterMessage("Reaped orphaned engagement sandboxes").Len() != 1 {
		t.Error("reaping should be logged")
	}

	fakeDockerSet(t, state, "fail", "volume rm")
	s.reap(ctx, engagements)
	if logs.FilterMessage("Could not reap every orphaned engagement sandbox").Len() != 1 {
		t.Error("a failed reap should warn")
	}
}

func TestReapWithoutManagerIsNoOp(t *testing.T) {
	t.Parallel()
	s, state, _ := testSandboxes(t)
	s.reap(context.Background(), &pgdb.Engagements{})
	if len(fakeDockerCalls(t, state)) > 1 {
		t.Error("no manager: nothing should run")
	}
}

func TestWatchEgressPublishesGatewayDenials(t *testing.T) {
	t.Parallel()
	s, state, _ := testSandboxes(t)
	fakeDockerSet(t, state, "image", "img")
	fakeDockerSet(t, state, "denied", `{"nftables":[{"set":{"elem":["198.51.100.9"]}}]}`)

	bus := events.NewMemBusWithDrain(nil, 16, events.DrainConfig{}, zap.NewNop())
	ch, unsub := bus.Subscribe(events.Filter{Type: events.TypeScopeViolation})
	defer unsub()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.watchEgress(ctx, bus, time.Millisecond)
	}()
	defer func() { cancel(); <-done }()

	if _, err := s.router()(bound(t, 2, false), 2, true); err != nil {
		t.Fatal(err)
	}
	select {
	case ev := <-ch:
		if ev.EngagementID != 2 || ev.Payload["destination"] != "198.51.100.9" {
			t.Errorf("event = %+v", ev)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no scope_violation published for the denied destination")
	}

	// A released engagement stops being watched and a failing gateway read is skipped.
	s.release(context.Background(), 2)
	fakeDockerSet(t, state, "fail", "nft")
}

func TestWatchEgressWithoutBusReturns(t *testing.T) {
	t.Parallel()
	s, _, _ := testSandboxes(t)
	done := make(chan struct{})
	go func() { s.watchEgress(context.Background(), nil, time.Hour); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("watchEgress with no bus should return immediately")
	}
}

func TestWatchEgressKeepsRunningWithoutAManager(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	bus := events.NewMemBusWithDrain(nil, 8, events.DrainConfig{}, zap.NewNop())
	s := &engagementSandboxes{}
	done := make(chan struct{})
	go func() {
		s.watchEgress(ctx, bus, time.Millisecond)
		close(done)
	}()
	time.Sleep(10 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("watchEgress did not stop")
	}
}
