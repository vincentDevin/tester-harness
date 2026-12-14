package sandbox

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeDocker records docker invocations and answers from a tiny state model.
type fakeDocker struct {
	mu        sync.Mutex
	calls     []string
	running   map[string]bool
	failOn    string
	listLabel string
	gatewayIP string
	gatewayUp bool
	// drained is what a capture proxy's drain prints.
	drained string
}

func (f *fakeDocker) run(_ context.Context, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	line := strings.Join(args, " ")
	f.calls = append(f.calls, line)
	if f.failOn != "" && strings.HasPrefix(line, f.failOn) {
		return []byte("boom"), errors.New("exit status 1")
	}
	switch args[0] {
	case "inspect":
		name := args[len(args)-1]
		if strings.HasSuffix(name, "-egress") {
			return []byte(f.gatewayIP + "\n"), nil
		}
		if running, ok := f.running[name]; ok {
			if running {
				return []byte("true\n"), nil
			}
			return []byte("false\n"), nil
		}
		return []byte("Error: No such object: " + name), errors.New("exit status 1")
	case "run":
		f.running[args[3]] = true
	case "create":
		f.running[args[2]] = false
	case "exec":
		if strings.HasSuffix(args[1], "-egress") && !f.gatewayUp {
			return []byte("Error: no table"), errors.New("exit status 1")
		}
		if strings.Contains(line, "capture-proxy drain") {
			return []byte(f.drained), nil
		}
	case "start":
		f.running[args[1]] = true
	case "rm":
		for _, n := range args[1:] {
			delete(f.running, n)
		}
	case "ps":
		return []byte(f.listLabel), nil
	}
	return nil, nil
}

func newTestManager(t *testing.T, readOnly bool) (*Manager, *fakeDocker) {
	t.Helper()
	m, err := NewManager(ManagerConfig{Base: Config{Enabled: true}, Image: "sandbox:test", ReadOnly: readOnly,
		SecurityOpts: []string{"apparmor=unconfined"}})
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeDocker{running: map[string]bool{}, gatewayIP: "10.88.0.2", gatewayUp: true}
	m.run = f.run
	return m, f
}

func TestManagerRunArgsAreHardened(t *testing.T) {
	m, _ := newTestManager(t, true)
	got := strings.Join(m.runArgs(42, ""), " ")
	for _, want := range []string{
		"--name th-eng-42", "--label " + EngagementLabel + "=42", "--network th-eng-42",
		"--cap-drop ALL --cap-add NET_RAW --cap-add NET_ADMIN --cap-add NET_BIND_SERVICE",
		"--security-opt no-new-privileges", "--security-opt apparmor=unconfined",
		"--pids-limit 2048", "--memory 4g",
		"-v th-eng-42-ws:/workspace", "-e HOME=/workspace/home",
		"--read-only", "--tmpfs /tmp:rw,nosuid,nodev,size=1g", "-v th-eng-42-venv:/opt/venv",
		"sandbox:test sleep infinity",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("run args missing %q:\n%s", want, got)
		}
	}
	for _, bad := range []string{"--privileged", "docker.sock", "--network host", "--cap-add ALL"} {
		if strings.Contains(got, bad) {
			t.Errorf("run args must not contain %q", bad)
		}
	}
}

func TestManagerEnsureCreatesOnceAndRoutes(t *testing.T) {
	m, f := newTestManager(t, false)
	ctx := context.Background()
	cfg, err := m.Ensure(ctx, 7, EgressPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ContainerName != "th-eng-7" || !cfg.Enabled || cfg.Scope != nil {
		t.Fatalf("config = %+v, want the engagement container with no base scope", cfg)
	}
	created := len(f.calls)
	if _, err := m.Ensure(ctx, 7, EgressPolicy{}); err != nil || len(f.calls) != created {
		t.Fatalf("a second Ensure must reuse the running container without docker calls (calls %d -> %d)", created, len(f.calls))
	}
	joined := strings.Join(f.calls, "\n")
	for _, want := range []string{"network create", "volume create --label " + EngagementLabel + "=7 th-eng-7-ws", "run -d --name th-eng-7", "exec th-eng-7 mkdir -p /workspace/home"} {
		if !strings.Contains(joined, want) {
			t.Errorf("creation missing %q:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "-venv") {
		t.Error("without a read-only root there is no venv volume")
	}
}

func TestManagerEnsureStartsAStoppedContainer(t *testing.T) {
	m, f := newTestManager(t, false)
	f.running["th-eng-3"] = false
	if _, err := m.Ensure(context.Background(), 3, EgressPolicy{}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(f.calls, "\n"), "run -d") || !f.running["th-eng-3"] {
		t.Fatalf("a stopped container should be started, not recreated: %v", f.calls)
	}
}

func TestManagerFailedCreateCleansUp(t *testing.T) {
	m, f := newTestManager(t, true)
	f.failOn = "run -d"
	if _, err := m.Ensure(context.Background(), 5, EgressPolicy{}); err == nil {
		t.Fatal("a failed docker run must fail Ensure")
	}
	joined := strings.Join(f.calls, "\n")
	if !strings.Contains(joined, "network rm th-eng-5") || !strings.Contains(joined, "volume rm -f th-eng-5-ws th-eng-5-venv") {
		t.Errorf("a failed create must remove what it made:\n%s", joined)
	}
	if _, ok := m.Lookup(context.Background(), 5); ok {
		t.Error("a failed engagement sandbox must not be reported as ready")
	}
}

func TestManagerLookupNeverCreates(t *testing.T) {
	m, f := newTestManager(t, false)
	if _, ok := m.Lookup(context.Background(), 9); ok {
		t.Fatal("no container yet")
	}
	if strings.Contains(strings.Join(f.calls, "\n"), "run -d") {
		t.Fatal("Lookup must not create a container")
	}
	f.running["th-eng-9"] = true
	if cfg, ok := m.Lookup(context.Background(), 9); !ok || cfg.ContainerName != "th-eng-9" {
		t.Fatalf("a running container should be found, got %+v %v", cfg, ok)
	}
}

func TestManagerDestroyAndReap(t *testing.T) {
	m, f := newTestManager(t, true)
	ctx := context.Background()
	for _, id := range []int64{1, 2} {
		if _, err := m.Ensure(ctx, id, EgressPolicy{}); err != nil {
			t.Fatal(err)
		}
	}
	f.listLabel = "1\n2\n"
	removed, err := m.Reap(ctx, func(_ context.Context, id int64) bool { return id == 2 })
	if err != nil || removed != 1 {
		t.Fatalf("Reap removed %d (%v), want only the inactive engagement 1", removed, err)
	}
	if f.running["th-eng-1"] || !f.running["th-eng-2"] {
		t.Fatalf("running after reap: %v", f.running)
	}
	if _, ok := m.Lookup(ctx, 1); ok {
		t.Error("a reaped engagement must not be routed to")
	}
}

func TestNewManagerRequiresDockerAndImage(t *testing.T) {
	if _, err := NewManager(ManagerConfig{Base: Config{Enabled: false}, Image: "x"}); err == nil {
		t.Error("the local transport cannot host engagement sandboxes")
	}
	if _, err := NewManager(ManagerConfig{Base: Config{Enabled: true, Transport: TransportSSH}, Image: "x"}); err == nil {
		t.Error("ssh sandboxes are operator-managed boxes, not per-engagement containers")
	}
	if _, err := NewManager(ManagerConfig{Base: Config{Enabled: true}}); err == nil {
		t.Error("an image is required")
	}
}

func newEgressManager(t *testing.T) (*Manager, *fakeDocker) {
	t.Helper()
	m, f := newTestManager(t, true)
	m.cfg.Egress = &EgressConfig{Image: "egress:test"}
	m.gatewayPoll, m.gatewayTries = time.Millisecond, 3
	return m, f
}

func TestManagerEgressPutsTheSandboxBehindItsGateway(t *testing.T) {
	m, f := newEgressManager(t)
	policy := EgressPolicy{CIDRs: []string{"198.51.100.0/24"}, Hosts: []string{"app.example.com"},
		ExcludedCIDRs: []string{"198.51.100.7/32", "198.51.100.16/28"},
		OperatorHosts: []string{"feeds.example.net"}, DNSPins: []DNSPin{{Hostname: "app.example.com", IPs: []string{"203.0.113.7"}}},
		PinnedIPs: []string{"203.0.113.7"}}
	if _, err := m.Ensure(context.Background(), 8, policy); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(f.calls, "\n")
	order := []string{
		"network create -d macvlan --internal --label " + EngagementLabel + "=8 th-eng-8",
		"create --name th-eng-8-egress",
		"network connect th-eng-8 th-eng-8-egress",
		"start th-eng-8-egress",
		"exec th-eng-8-egress nft list table inet egress",
		"run -d --name th-eng-8",
		"exec th-eng-8 ip route replace default via 10.88.0.2",
	}
	last := -1
	for _, want := range order {
		i := strings.Index(joined, want)
		if i < 0 || i < last {
			t.Fatalf("expected %q after the previous step:\n%s", want, joined)
		}
		last = i
	}
	for _, want := range []string{
		"--sysctl net.ipv4.ip_forward=1", "--cap-drop ALL --cap-add NET_ADMIN",
		"-e EGRESS_ALLOW_CIDRS=198.51.100.0/24", "-e EGRESS_ALLOW_HOSTS=app.example.com",
		"-e EGRESS_EXCLUDED_CIDRS=198.51.100.7/32,198.51.100.16/28",
		"-e EGRESS_OPERATOR_HOSTS=feeds.example.net", "-e EGRESS_DNS_PINS=app.example.com=203.0.113.7",
		"-e EGRESS_PINNED_IPS=203.0.113.7",
		"--dns 10.88.0.2",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("egress flow missing %q", want)
		}
	}
	if err := m.Destroy(context.Background(), 8); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(f.calls, "\n"), "rm -f -v th-eng-8 th-eng-8-egress") {
		t.Error("destroy must remove the gateway with the sandbox")
	}
}

func TestManagerRefusesASandboxWhoseGatewayNeverLoads(t *testing.T) {
	m, f := newEgressManager(t)
	f.gatewayUp = false
	if _, err := m.Ensure(context.Background(), 9, EgressPolicy{}); err == nil || !strings.Contains(err.Error(), "did not come up") {
		t.Fatalf("a gateway whose firewall never loads must fail Ensure, got %v", err)
	}
	if strings.Contains(strings.Join(f.calls, "\n"), "run -d --name th-eng-9") {
		t.Fatal("the sandbox must never be created behind a gateway that is not filtering")
	}
}

func TestManagerRecycleKeepsVolumes(t *testing.T) {
	m, f := newTestManager(t, true)
	ctx := context.Background()
	if _, err := m.Ensure(ctx, 3, EgressPolicy{}); err != nil {
		t.Fatal(err)
	}
	f.calls = nil
	if err := m.Recycle(ctx, 3); err != nil {
		t.Fatalf("Recycle: %v", err)
	}
	joined := strings.Join(f.calls, "\n")
	if !strings.Contains(joined, "rm -f -v th-eng-3 th-eng-3-egress") || !strings.Contains(joined, "network rm th-eng-3") {
		t.Errorf("Recycle did not remove the containers and network:\n%s", joined)
	}
	if strings.Contains(joined, "volume rm") {
		t.Errorf("Recycle removed the workspace volumes:\n%s", joined)
	}
	if _, ok := m.Lookup(ctx, 3); ok {
		t.Error("a recycled sandbox is still routed to")
	}
	if _, err := m.Ensure(ctx, 3, EgressPolicy{}); err != nil || !f.running["th-eng-3"] {
		t.Errorf("the next call did not recreate the sandbox (%v)", err)
	}
}
