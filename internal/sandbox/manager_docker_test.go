package sandbox

import (
	"context"
	"net"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"tester-harness/internal/capture"
)

// TestManagerAgainstDocker drives a real Docker engine. It is opt-in
// (HARNESS_TEST_DOCKER=1) because CI jobs have no Docker access; set
// HARNESS_TEST_SANDBOX_IMAGE to try the real sandbox image.
func TestManagerAgainstDocker(t *testing.T) {
	if os.Getenv("HARNESS_TEST_DOCKER") == "" {
		t.Skip("set HARNESS_TEST_DOCKER=1 to run against a local Docker engine")
	}
	image := os.Getenv("HARNESS_TEST_SANDBOX_IMAGE")
	if image == "" {
		image = "alpine:3.24.4"
	}
	m, err := NewManager(ManagerConfig{Base: Config{Enabled: true}, Image: image, Prefix: "thtest-eng-", ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	const a, b int64 = 900001, 900002
	t.Cleanup(func() {
		_ = m.Destroy(context.Background(), a)
		_ = m.Destroy(context.Background(), b)
	})
	sh := func(cfg Config, script string) (string, error) {
		out, err := Command(ctx, cfg, "sh", "-c", script).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}

	cfgA, err := m.Ensure(ctx, a, EgressPolicy{})
	if err != nil {
		t.Fatalf("ensure A: %v", err)
	}
	if out, err := sh(cfgA, "echo planted > $HOME/.curlrc && cat $HOME/.curlrc"); err != nil || out != "planted" {
		t.Fatalf("engagement A should have a writable home: %q %v", out, err)
	}
	cfgB, err := m.Ensure(ctx, b, EgressPolicy{})
	if err != nil {
		t.Fatalf("ensure B: %v", err)
	}
	if out, _ := sh(cfgB, "test -e $HOME/.curlrc && echo LEAKED || echo clean"); out != "clean" {
		t.Fatalf("engagement B must not see A's files, got %q", out)
	}
	if _, err := sh(cfgA, "touch /etc/planted"); err == nil {
		t.Error("the image must be read-only outside /tmp and /workspace")
	}
	if out, err := sh(cfgA, "touch /tmp/ok && echo ok"); err != nil || out != "ok" {
		t.Errorf("/tmp must be writable: %q %v", out, err)
	}
	status, _ := sh(cfgA, "grep -E '^(CapEff|NoNewPrivs)' /proc/self/status")
	if !strings.Contains(status, "CapEff:\t0000000000003400") {
		t.Errorf("effective capabilities should be exactly NET_BIND_SERVICE, NET_ADMIN and NET_RAW (0x3400):\n%s", status)
	}
	if !strings.Contains(status, "NoNewPrivs:\t1") {
		t.Errorf("no-new-privileges must be set:\n%s", status)
	}

	if err := m.Destroy(ctx, a); err != nil {
		t.Fatalf("destroy A: %v", err)
	}
	if _, ok := m.Lookup(ctx, a); ok {
		t.Fatal("a destroyed sandbox must be gone")
	}
	if n, err := m.Reap(ctx, func(context.Context, int64) bool { return false }); err != nil || n < 1 {
		t.Fatalf("reap should remove B: removed %d, %v", n, err)
	}
	if _, ok := m.Lookup(ctx, b); ok {
		t.Fatal("a reaped sandbox must be gone")
	}
}

// TestManagerEgressAgainstDocker puts a sandbox behind a real gateway and
// reaches only controlled target containers on Docker's local bridge. Opt-in:
// HARNESS_TEST_EGRESS_IMAGE names a built Dockerfile.egress image.
func TestManagerEgressAgainstDocker(t *testing.T) {
	gwImage := os.Getenv("HARNESS_TEST_EGRESS_IMAGE")
	if gwImage == "" {
		t.Skip("set HARNESS_TEST_EGRESS_IMAGE to a built Dockerfile.egress image")
	}
	image := os.Getenv("HARNESS_TEST_SANDBOX_IMAGE")
	if image == "" {
		image = "alpine:3.24.4"
	}
	m, err := NewManager(ManagerConfig{Base: Config{Enabled: true}, Image: image, Prefix: "thtest-egr-",
		ReadOnly: true, Egress: &EgressConfig{Image: gwImage}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	const id int64 = 900101
	t.Cleanup(func() { _ = m.Destroy(context.Background(), id) })
	allowedIP := dockerTestHTTPServer(t, m, "thtest-egress-allowed")
	excludedIP := dockerTestHTTPServer(t, m, "thtest-egress-excluded")
	const target = "allowed-target.test"
	scope := Scope{Hostnames: []string{target}, DNSPins: []DNSPin{{Hostname: target, IPs: []string{allowedIP}}}}
	policy := EgressPolicyFor(scope, target, nil)
	if !strings.Contains(formatDNSPins(policy.DNSPins), target+"="+allowedIP) || !strings.Contains(strings.Join(policy.PinnedIPs, ","), allowedIP) {
		t.Fatalf("the engagement policy did not carry its signed DNS pin: %+v", policy)
	}
	cfg, err := m.Ensure(ctx, id, policy)
	if err != nil {
		t.Fatalf("ensure: %v", err)
	}
	probe := func(script string) string {
		out, _ := Command(ctx, cfg, "sh", "-c", script).CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	reach := func(host string) string {
		return probe("nc -z -w 5 " + host + " 8080 >/dev/null 2>&1 && echo REACHED || echo blocked")
	}
	if got := probe("wget -q -T 8 -O - http://" + target + ":8080/"); got != "local-test-target" {
		t.Errorf("the signed DNS pin should reach its controlled target, got %q", got)
	}
	if got := reach(allowedIP); got != "REACHED" {
		t.Errorf("the pinned address should be reachable, got %q", got)
	}
	if got := reach(excludedIP); got != "blocked" {
		t.Errorf("the controlled out-of-scope address must be dropped, got %q", got)
	}
	// Raw-socket scanners go through the gateway too (when the image has nmap).
	if probe("command -v nmap >/dev/null && echo yes") == "yes" {
		if got := probe("nmap -sS -Pn -n -p 8080 --max-retries 1 " + allowedIP + " | grep -o '8080/tcp [a-z]*'"); got != "8080/tcp open" {
			t.Errorf("a SYN scan of a pinned host should see the port open, got %q", got)
		}
		if got := probe("nmap -sS -Pn -n -p 8080 --max-retries 1 " + excludedIP + " | grep -o '8080/tcp [a-z]*'"); got != "8080/tcp filtered" {
			t.Errorf("a SYN scan of the out-of-scope host must be dropped, got %q", got)
		}
	}
	denied, err := m.EgressDenied(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(denied, ","), excludedIP) {
		t.Errorf("the gateway should record the controlled denied destination, got %v", denied)
	}
}

// TestManagerCaptureAgainstDocker runs a capturing sandbox behind a real
// gateway. It spools an allowed exchange and records exclusions in both the
// forwarding and proxy paths. The sandbox image needs curl.
func TestManagerCaptureAgainstDocker(t *testing.T) {
	gwImage := os.Getenv("HARNESS_TEST_EGRESS_IMAGE")
	if gwImage == "" {
		t.Skip("set HARNESS_TEST_EGRESS_IMAGE to a built Dockerfile.egress image")
	}
	image := os.Getenv("HARNESS_TEST_SANDBOX_IMAGE")
	if image == "" {
		image = "alpine:3.24.4"
	}
	ca, err := capture.NewCA("test capture CA", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(ManagerConfig{Base: Config{Enabled: true}, Image: image, Prefix: "thtest-cap-", ReadOnly: true,
		Egress: &EgressConfig{Image: gwImage, CaptureCA: func() (*capture.CA, error) { return ca, nil }}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	const id int64 = 900201
	t.Cleanup(func() { _ = m.Destroy(context.Background(), id) })
	targetIP := dockerTestHTTPServer(t, m, "thtest-capture-target")
	forwardExcludedIP := dockerTestHTTPServer(t, m, "thtest-capture-forward-excluded")
	proxyExcludedIP := dockerTestHTTPServer(t, m, "thtest-capture-proxy-excluded")
	bridge, err := m.run(ctx, "network", "inspect", "-f", "{{(index .IPAM.Config 0).Subnet}}", "bridge")
	if err != nil {
		t.Fatalf("inspect local target network: %s: %v", bridge, err)
	}
	allowedCIDR := strings.TrimSpace(string(bridge))
	_, allowedNet, err := net.ParseCIDR(allowedCIDR)
	if err != nil || !allowedNet.Contains(net.ParseIP(targetIP)) ||
		!allowedNet.Contains(net.ParseIP(forwardExcludedIP)) || !allowedNet.Contains(net.ParseIP(proxyExcludedIP)) {
		t.Fatalf("local targets %s, %s, %s must all be in the allow range %q", targetIP, forwardExcludedIP, proxyExcludedIP, allowedCIDR)
	}
	const target = "capture-target.test"
	scope := Scope{
		CIDRs:     []string{allowedCIDR},
		Hostnames: []string{target},
		DNSPins:   []DNSPin{{Hostname: target, IPs: []string{targetIP}}},
		Deny:      &Targets{CIDRs: []string{forwardExcludedIP}},
	}
	scope = scope.UnderAuthorization(AuthorizationRef{ID: 1, Scope: &TargetScope{
		CIDRs: []string{allowedCIDR}, Hostnames: []string{target}, Deny: &Targets{CIDRs: []string{proxyExcludedIP}},
	}})
	policy := EgressPolicyFor(scope, target, nil)
	policy.Capture = true
	cfg, err := m.Ensure(ctx, id, policy)
	if err != nil {
		t.Fatalf("ensure: %v", err)
	}
	probe := func(script string) string {
		out, _ := Command(ctx, cfg, "sh", "-c", script).CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	if probe("command -v curl >/dev/null && echo yes") != "yes" {
		t.Skip("the sandbox image has no curl")
	}
	if got := probe("curl -s -m 20 -o /dev/null -w '%{http_code}' http://" + target + ":8080/"); got != "200" {
		t.Fatalf("HTTP through the capture proxy = %q", got)
	}
	drained, err := m.DrainCapture(ctx, id, 50)
	if err != nil || len(drained) == 0 || drained[0].Host != target || drained[0].Status != 200 {
		t.Errorf("the gateway's spool = %+v, %v", drained, err)
	}
	if got := probe("curl --noproxy '*' -fsS -m 8 http://" + targetIP + ":8080/"); got != "local-test-target" {
		t.Errorf("HTTP forwarding to the allowed address = %q", got)
	}
	for _, tc := range []struct {
		name, ip string
		opts     []string
	}{
		{name: "forwarding", ip: forwardExcludedIP, opts: []string{"--noproxy", "*"}},
		{name: "capture proxy", ip: proxyExcludedIP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"-fsS", "-m", "5"}, tc.opts...)
			out, err := Command(ctx, cfg, "curl", append(args, "http://"+tc.ip+":8080/")...).CombinedOutput()
			if err == nil {
				t.Errorf("excluded address %s responded: %s", tc.ip, out)
			}
			denied, err := m.EgressDenied(ctx, id)
			if err != nil || !slices.Contains(denied, tc.ip) {
				t.Errorf("gateway denials should contain %s, got %v: %v (curl: %s)", tc.ip, denied, err, out)
			}
		})
	}
}

func dockerTestHTTPServer(t *testing.T, m *Manager, name string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	targetImage := "alpine:3.24.4"
	_, err := m.run(ctx, "run", "-d", "--name", name, "--network", "bridge", targetImage,
		"sh", "-c", `cat > /tmp/respond <<'EOF'
#!/bin/sh
printf 'HTTP/1.1 200 OK\r\nContent-Length: 17\r\nConnection: close\r\n\r\nlocal-test-target'
EOF
chmod +x /tmp/respond
while true; do nc -l -p 8080 -e /tmp/respond; done`)
	if err != nil {
		t.Fatalf("start controlled target %s: %v", name, err)
	}
	t.Cleanup(func() { _, _ = m.run(context.Background(), "rm", "-f", name) })
	out, err := m.run(ctx, "inspect", "-f", `{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}`, name)
	if err != nil || net.ParseIP(strings.TrimSpace(string(out))) == nil {
		t.Fatalf("inspect controlled target %s address %q: %v", name, strings.TrimSpace(string(out)), err)
	}
	return strings.TrimSpace(string(out))
}
