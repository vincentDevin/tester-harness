package sandbox

import (
	"context"
	"errors"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

var errExit = errors.New("exit status 1")

func TestManagerDefaultRunnerFailsWhenDockerIsMissing(t *testing.T) {
	t.Parallel()
	m, err := NewManager(ManagerConfig{
		Base:  Config{Enabled: true, DockerBin: "no-such-docker-binary-for-tests", DockerHost: "tcp://192.0.2.1:2375"},
		Image: "sandbox:test",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, ok := m.Lookup(ctx, 1); ok {
		t.Fatal("Lookup reported a sandbox without a docker binary")
	}
	if _, err := m.Ensure(ctx, 1, EgressPolicy{}); err == nil || !strings.Contains(err.Error(), "create sandbox") {
		t.Fatalf("Ensure err = %v, want a create failure", err)
	}
	if m.isReady(1) {
		t.Fatal("a failed Ensure marked the engagement ready")
	}
}

func TestManagerEnsureRefusesWithoutAnEngagement(t *testing.T) {
	t.Parallel()
	m, f := newTestManager(t, false)
	for _, id := range []int64{0, -3} {
		if _, err := m.Ensure(context.Background(), id, EgressPolicy{}); err == nil {
			t.Fatalf("Ensure(%d) succeeded", id)
		}
		if _, ok := m.Lookup(context.Background(), id); ok {
			t.Fatalf("Lookup(%d) found a sandbox", id)
		}
	}
	if len(f.calls) != 0 {
		t.Fatalf("docker was called: %v", f.calls)
	}
}

func TestManagerEnsureStartFailure(t *testing.T) {
	t.Parallel()
	m, f := newTestManager(t, false)
	f.running["th-eng-4"] = false
	f.failOn = "start"
	_, err := m.Ensure(context.Background(), 4, EgressPolicy{})
	if err == nil || !strings.Contains(err.Error(), "start sandbox th-eng-4") {
		t.Fatalf("err = %v", err)
	}
	if m.isReady(4) {
		t.Fatal("engagement marked ready after a failed start")
	}
}

func TestManagerLookupStoppedOrAbsent(t *testing.T) {
	t.Parallel()
	m, f := newTestManager(t, false)
	f.running["th-eng-2"] = false
	if _, ok := m.Lookup(context.Background(), 2); ok {
		t.Fatal("a stopped container counted as running")
	}
	if _, ok := m.Lookup(context.Background(), 3); ok {
		t.Fatal("an absent container counted as running")
	}
	f.running["th-eng-5"] = true
	cfg, ok := m.Lookup(context.Background(), 5)
	if !ok || cfg.ContainerName != "th-eng-5" || cfg.Scope != nil {
		t.Fatalf("Lookup = %+v, %v", cfg, ok)
	}
	if got := m.Running(); !reflect.DeepEqual(got, []int64{5}) {
		t.Fatalf("Running = %v", got)
	}
	if cfg, ok := m.Lookup(context.Background(), 5); !ok || cfg.ContainerName != "th-eng-5" {
		t.Fatalf("cached Lookup = %+v, %v", cfg, ok)
	}
}

func TestManagerCreateStepFailuresRollBack(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		ro     bool
		failOn string
		want   string
	}{
		{"network", false, "network create", "network create"},
		{"workspace volume", false, "volume create", "volume create"},
		{"venv volume", true, "volume create --label tester-harness.engagement=9 th-eng-9-venv", "volume create"},
		{"run", false, "run", "run -d"},
		{"workdir", false, "exec th-eng-9 mkdir", "exec th-eng-9"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			m, f := newTestManager(t, tc.ro)
			f.failOn = tc.failOn
			_, err := m.Ensure(context.Background(), 9, EgressPolicy{})
			if err == nil || !strings.Contains(err.Error(), "create sandbox th-eng-9") {
				t.Fatalf("err = %v", err)
			}
			if m.isReady(9) {
				t.Fatal("marked ready after a failed create")
			}
			var rolledBack bool
			for _, c := range f.calls {
				if strings.HasPrefix(c, "rm -f -v th-eng-9") {
					rolledBack = true
				}
			}
			if !rolledBack {
				t.Fatalf("partial sandbox not torn down: %v", f.calls)
			}
		})
	}
}

func TestManagerCreateToleratesAlreadyExisting(t *testing.T) {
	t.Parallel()
	m, _ := newTestManager(t, false)
	calls := 0
	m.run = func(_ context.Context, args ...string) ([]byte, error) {
		calls++
		if args[0] == "inspect" {
			return []byte("Error: No such object"), errExit
		}
		if args[0] == "network" || args[0] == "volume" {
			return []byte("Error: network with name th-eng-6 already exists"), errExit
		}
		return nil, nil
	}
	if _, err := m.Ensure(context.Background(), 6, EgressPolicy{}); err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	if !m.isReady(6) {
		t.Fatal("not ready")
	}
}

func TestManagerEgressGatewayFailures(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		failOn string
		ip     string
		want   string
	}{
		{"gateway create", "create --name th-eng-8-egress", "10.88.0.2", "create sandbox th-eng-8"},
		{"gateway connect", "network connect", "10.88.0.2", "network connect"},
		{"gateway start", "start th-eng-8-egress", "10.88.0.2", "start th-eng-8-egress"},
		{"address lookup", "inspect -f", "10.88.0.2", "inspect"},
		{"no address", "", "", "has no address"},
		{"ipv6 address", "", "fd00::2", "has no address"},
		{"sandbox route", "exec th-eng-8 ip route", "10.88.0.2", "exec th-eng-8"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			m, f := newEgressManager(t)
			f.failOn = tc.failOn
			f.gatewayIP = tc.ip
			_, err := m.Ensure(context.Background(), 8, EgressPolicy{})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if m.isReady(8) {
				t.Fatal("marked ready")
			}
		})
	}
}

func TestManagerEgressGatewayWaitHonoursCancellation(t *testing.T) {
	t.Parallel()
	m, f := newEgressManager(t)
	f.gatewayUp = false
	m.gatewayPoll = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := m.Ensure(ctx, 8, EgressPolicy{})
	if err == nil || !strings.Contains(err.Error(), "context canceled") {
		t.Fatalf("err = %v", err)
	}
}

func TestManagerEgressDenied(t *testing.T) {
	t.Parallel()
	m, f := newTestManager(t, false)
	if got, err := m.EgressDenied(context.Background(), 1); got != nil || err != nil {
		t.Fatalf("no egress: %v, %v", got, err)
	}
	m, f = newEgressManager(t)
	m.run = func(_ context.Context, args ...string) ([]byte, error) {
		f.calls = append(f.calls, strings.Join(args, " "))
		if strings.Contains(f.failOn, "x") {
			return []byte("no gateway"), errExit
		}
		return []byte(`{"nftables":[{"set":{"elem":["203.0.113.9",{"elem":{"val":"203.0.113.10"}}]}},{"metainfo":{}}]}`), nil
	}
	got, err := m.EgressDenied(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(got)
	if !reflect.DeepEqual(got, []string{"203.0.113.10", "203.0.113.9"}) {
		t.Fatalf("denied = %v", got)
	}
	if last := f.calls[len(f.calls)-1]; !strings.HasPrefix(last, "exec th-eng-1-egress nft") {
		t.Fatalf("call = %q", last)
	}
	f.failOn = "x"
	if _, err := m.EgressDenied(context.Background(), 1); err == nil || !strings.Contains(err.Error(), "no gateway") {
		t.Fatalf("err = %v", err)
	}
}

func TestManagerReapFailures(t *testing.T) {
	t.Parallel()
	m, f := newTestManager(t, false)
	f.failOn = "ps"
	if n, err := m.Reap(context.Background(), nil); err == nil || n != 0 || !strings.Contains(err.Error(), "list engagement sandboxes") {
		t.Fatalf("Reap = %d, %v", n, err)
	}

	m, f = newTestManager(t, false)
	f.listLabel = "1\n2\n2\nbogus\n-4\n3\n"
	f.failOn = "rm -f -v th-eng-1"
	n, err := m.Reap(context.Background(), func(_ context.Context, id int64) bool { return id == 3 })
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("err = %v", err)
	}
	if n != 1 {
		t.Fatalf("removed = %d, want 1 (engagement 2 only)", n)
	}
}

func TestManagerRecycleReportsTeardownFailure(t *testing.T) {
	t.Parallel()
	m, f := newTestManager(t, false)
	if _, err := m.Ensure(context.Background(), 3, EgressPolicy{}); err != nil {
		t.Fatal(err)
	}
	f.failOn = "network rm"
	if err := m.Recycle(context.Background(), 3); err == nil || !strings.Contains(err.Error(), "network rm") {
		t.Fatalf("err = %v", err)
	}
	if m.isReady(3) {
		t.Fatal("still ready after Recycle")
	}
}

func TestNotFound(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]bool{
		"Error: No such container: x": true,
		"network th-eng-1 not found":  true,
		"permission denied":           false,
		"":                            false,
	} {
		if got := notFound([]byte(in)); got != want {
			t.Errorf("notFound(%q) = %v", in, got)
		}
	}
}
