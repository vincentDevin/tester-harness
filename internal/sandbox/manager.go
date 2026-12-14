package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"tester-harness/internal/capture"
	"tester-harness/internal/egress"
)

// EngagementLabel marks the containers, networks and volumes created for an
// engagement; its value is the engagement id.
const EngagementLabel = "tester-harness.engagement"

// ManagerConfig configures per-engagement sandbox containers.
type ManagerConfig struct {
	// Base supplies the docker binary and host; it must use the docker or tcp
	// transport.
	Base Config
	// Image is the sandbox image each engagement container runs.
	Image string
	// Prefix names an engagement's container, network and volumes
	// (default "th-eng-").
	Prefix string
	// Memory is the container memory limit (docker --memory, default "4g").
	Memory string
	// PidsLimit caps processes in the container (default 2048).
	PidsLimit int
	// ReadOnly mounts the image read-only; /tmp and /run are tmpfs, and the
	// workspace and the Python venv are per-engagement volumes.
	ReadOnly bool
	// SecurityOpts are extra --security-opt values (for example a host that
	// requires apparmor=unconfined). no-new-privileges is always set.
	SecurityOpts []string
	// Egress, when set, puts each sandbox behind its own egress gateway.
	// Without it the sandbox has an ordinary bridge network.
	Egress *EgressConfig
}

// Manager gives every engagement its own disposable sandbox container, so
// nothing written during one engagement (a .pth, .curlrc, git config, shell
// history) reaches another. Containers are created on first use and removed
// when the engagement finishes.
type Manager struct {
	cfg ManagerConfig
	run func(ctx context.Context, args ...string) ([]byte, error)
	// pipe is run with stdin.
	pipe func(ctx context.Context, stdin []byte, args ...string) ([]byte, error)

	mu    sync.Mutex
	locks map[int64]*sync.Mutex
	ready map[int64]bool

	// gatewayPoll is how often, and how many times, to wait for a gateway's
	// firewall to load.
	gatewayPoll  time.Duration
	gatewayTries int
}

// NewManager validates cfg and returns a manager that drives the docker CLI.
func NewManager(cfg ManagerConfig) (*Manager, error) {
	cfg.Base = cfg.Base.withDefaults()
	if t := DeriveTransport(cfg.Base); t != TransportDocker && t != TransportTCP {
		return nil, fmt.Errorf("per-engagement sandboxes need the docker transport, not %q", t)
	}
	if strings.TrimSpace(cfg.Image) == "" {
		return nil, errors.New("per-engagement sandboxes need an image (SANDBOX_IMAGE)")
	}
	if cfg.Prefix == "" {
		cfg.Prefix = "th-eng-"
	}
	if cfg.Memory == "" {
		cfg.Memory = "4g"
	}
	if cfg.PidsLimit <= 0 {
		cfg.PidsLimit = 2048
	}
	m := &Manager{cfg: cfg, locks: map[int64]*sync.Mutex{}, ready: map[int64]bool{},
		gatewayPoll: 200 * time.Millisecond, gatewayTries: 50}
	m.pipe = func(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, cfg.Base.DockerBin, cfg.Base.dockerArgs(args...)...) //nolint:gosec // G204: the sandbox transport runs tool commands by design, after the scope and approval gates
		if stdin != nil {
			cmd.Stdin = bytes.NewReader(stdin)
		}
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		// Callers parse stdout, so a CLI warning on stderr must not reach it.
		// On failure they read docker's error text, which is on stderr, and
		// docker logs replays the container's stderr there too.
		if err != nil || (len(args) > 0 && args[0] == "logs") {
			return append(stdout.Bytes(), stderr.Bytes()...), err
		}
		return stdout.Bytes(), nil
	}
	m.run = func(ctx context.Context, args ...string) ([]byte, error) { return m.pipe(ctx, nil, args...) }
	return m, nil
}

// Name is the engagement's container (and network) name.
func (m *Manager) Name(engagementID int64) string {
	return m.cfg.Prefix + strconv.FormatInt(engagementID, 10)
}

// Ensure starts the engagement's container if it is not running and returns
// the config that runs commands in it. policy is what its egress gateway
// allows when the sandbox is first created.
func (m *Manager) Ensure(ctx context.Context, engagementID int64, policy EgressPolicy) (Config, error) {
	if engagementID <= 0 {
		return Config{}, errors.New("an engagement sandbox needs an engagement")
	}
	lock := m.lockFor(engagementID)
	lock.Lock()
	defer lock.Unlock()
	if m.isReady(engagementID) {
		return m.configFor(engagementID), nil
	}
	name := m.Name(engagementID)
	state, err := m.run(ctx, "inspect", "-f", "{{.State.Running}}", name)
	switch {
	case err == nil && strings.TrimSpace(string(state)) == "true":
	case err == nil:
		if out, err := m.run(ctx, "start", name); err != nil {
			return Config{}, fmt.Errorf("start sandbox %s: %w: %s", name, err, strings.TrimSpace(string(out)))
		}
	default:
		if err := m.create(ctx, engagementID, policy); err != nil {
			return Config{}, err
		}
	}
	m.setReady(engagementID, true)
	return m.configFor(engagementID), nil
}

// Lookup returns the engagement's container config if it is running, without
// creating one.
func (m *Manager) Lookup(ctx context.Context, engagementID int64) (Config, bool) {
	if engagementID <= 0 {
		return Config{}, false
	}
	if m.isReady(engagementID) {
		return m.configFor(engagementID), true
	}
	state, err := m.run(ctx, "inspect", "-f", "{{.State.Running}}", m.Name(engagementID))
	if err != nil || strings.TrimSpace(string(state)) != "true" {
		return Config{}, false
	}
	m.setReady(engagementID, true)
	return m.configFor(engagementID), true
}

// Destroy removes the engagement's container, network and volumes.
func (m *Manager) Destroy(ctx context.Context, engagementID int64) error {
	lock := m.lockFor(engagementID)
	lock.Lock()
	defer lock.Unlock()
	m.setReady(engagementID, false)
	return m.destroyUnlocked(ctx, m.Name(engagementID))
}

// Reap destroys the sandboxes of engagements that are no longer active (left
// behind by a restart or crash) and returns how many it removed.
func (m *Manager) Reap(ctx context.Context, active func(ctx context.Context, engagementID int64) bool) (int, error) {
	out, err := m.run(ctx, "ps", "-a", "--filter", "label="+EngagementLabel,
		"--format", `{{.Label "`+EngagementLabel+`"}}`)
	if err != nil {
		return 0, fmt.Errorf("list engagement sandboxes: %w: %s", err, strings.TrimSpace(string(out)))
	}
	removed := 0
	seen := map[int64]bool{}
	var errs []error
	for line := range strings.SplitSeq(string(out), "\n") {
		id, perr := strconv.ParseInt(strings.TrimSpace(line), 10, 64)
		if perr != nil || id <= 0 || seen[id] || active(ctx, id) {
			continue
		}
		seen[id] = true
		if err := m.Destroy(ctx, id); err != nil {
			errs = append(errs, err)
			continue
		}
		removed++
	}
	return removed, errors.Join(errs...)
}

func (m *Manager) create(ctx context.Context, engagementID int64, policy EgressPolicy) error {
	name := m.Name(engagementID)
	label := EngagementLabel + "=" + strconv.FormatInt(engagementID, 10)
	step := func(args ...string) ([]byte, error) {
		out, err := m.run(ctx, args...)
		if err != nil && !alreadyExists(out) {
			return out, fmt.Errorf("create sandbox %s (%s): %w: %s",
				name, strings.Join(args[:2], " "), err, strings.TrimSpace(string(out)))
		}
		return out, nil
	}
	fail := func(err error) error { return errors.Join(err, m.destroyUnlocked(ctx, name)) }

	network := []string{"network", "create", "--label", label, name}
	if m.cfg.Egress != nil {
		// An internal macvlan segment has no bridge and no route out: its only
		// peer is the gateway, and frames addressed elsewhere go nowhere.
		network = []string{"network", "create", "-d", "macvlan", "--internal", "--label", label, name}
	}
	steps := [][]string{network, {"volume", "create", "--label", label, name + "-ws"}}
	if m.cfg.ReadOnly {
		steps = append(steps, []string{"volume", "create", "--label", label, name + "-venv"})
	}
	for _, args := range steps {
		if _, err := step(args...); err != nil {
			return fail(err)
		}
	}

	dns := ""
	var ca *capture.CA
	if m.cfg.Egress != nil {
		if policy.Capture && m.cfg.Egress.CaptureCA != nil {
			var err error
			if ca, err = m.cfg.Egress.CaptureCA(); err != nil {
				return fail(fmt.Errorf("create sandbox %s: the capture CA: %w", name, err))
			}
		}
		gw, err := m.startGateway(ctx, engagementID, policy, ca, step)
		if err != nil {
			return fail(err)
		}
		dns = gw
	}
	var env []string
	if ca != nil {
		env = captureEnv(dns)
	} else if m.cfg.Egress != nil && m.cfg.Egress.ProxyChain.Enabled() {
		env = proxyEnv(dns)
	}
	post := [][]string{m.runArgs(engagementID, dns, env...)}
	if dns != "" {
		post = append(post, []string{"exec", name, "ip", "route", "replace", "default", "via", dns})
	}
	post = append(post, []string{"exec", name, "mkdir", "-p", "/workspace/home"})
	for _, args := range post {
		if _, err := step(args...); err != nil {
			return fail(err)
		}
	}
	if ca != nil {
		// The sandbox trusts the system roots and the capture CA's
		// certificate; its key stays in the gateway.
		bundle := `{ cat /etc/ssl/certs/ca-certificates.crt 2>/dev/null; cat; } > ` + captureBundle
		if out, err := m.pipe(ctx, ca.CertPEM(), "exec", "-i", name, "sh", "-c", bundle); err != nil {
			return fail(fmt.Errorf("create sandbox %s: trust the capture CA: %w: %s", name, err, strings.TrimSpace(string(out))))
		}
	}
	return nil
}

// captureBundle is where a capturing sandbox's CA bundle is written.
const captureBundle = "/run/capture-ca-bundle.crt"

// proxyEnv points a sandbox's HTTP clients at the chain relay on its gateway.
func proxyEnv(gateway string) []string {
	proxy := "http://" + net.JoinHostPort(gateway, "3128")
	env := []string{"NO_PROXY=localhost,127.0.0.1,::1", "no_proxy=localhost,127.0.0.1,::1"}
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		env = append(env, k+"="+proxy)
	}
	return env
}

// captureEnv points a sandbox's HTTP clients at the capture proxy on its
// gateway and has them trust the bundle that includes the capture CA.
func captureEnv(gateway string) []string {
	proxy := "http://" + net.JoinHostPort(gateway, "3128")
	env := []string{"NO_PROXY=localhost,127.0.0.1,::1", "no_proxy=localhost,127.0.0.1,::1"}
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
		env = append(env, k+"="+proxy)
	}
	for _, k := range []string{"SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"} {
		env = append(env, k+"="+captureBundle)
	}
	return env
}

// startGateway runs the engagement's egress gateway and returns its address on
// the sandbox segment. It returns only once the gateway's firewall is loaded:
// forwarding is on from the start, so the sandbox must not exist before then.
// With ca, the gateway also runs the capture proxy, which is listening by the
// time this returns.
func (m *Manager) startGateway(ctx context.Context, engagementID int64, policy EgressPolicy, ca *capture.CA,
	step func(args ...string) ([]byte, error)) (string, error) {
	name, gw := m.Name(engagementID), m.Name(engagementID)+"-egress"
	label := EngagementLabel + "=" + strconv.FormatInt(engagementID, 10)
	create := []string{"create", "--name", gw, "--label", label, "--network", "bridge",
		"--cap-drop", "ALL", "--cap-add", "NET_ADMIN", "--cap-add", "NET_BIND_SERVICE",
		"--cap-add", "SETUID", "--cap-add", "SETGID",
		"--security-opt", "no-new-privileges", "--read-only", "--tmpfs", "/run",
		"--sysctl", "net.ipv4.ip_forward=1", "--pids-limit", "256", "--memory", "256m",
		"-e", "EGRESS_ALLOW_CIDRS=" + strings.Join(policy.CIDRs, ","),
		"-e", "EGRESS_EXCLUDED_CIDRS=" + strings.Join(policy.ExcludedCIDRs, ","),
		"-e", "EGRESS_ALLOW_HOSTS=" + strings.Join(policy.Hosts, ","),
		"-e", "EGRESS_OPERATOR_HOSTS=" + strings.Join(policy.OperatorHosts, ","),
		"-e", "EGRESS_DNS_PINS=" + formatDNSPins(policy.DNSPins),
		"-e", "EGRESS_PINNED_IPS=" + strings.Join(policy.PinnedIPs, ","),
	}
	if ca != nil {
		// The proxy runs as the gateway's capture user (uid 3128), which owns
		// this tmpfs: the gateway cannot chown.
		create = append(create, "-e", "EGRESS_CAPTURE=1",
			"--tmpfs", "/run/capture:rw,noexec,nosuid,nodev,size=128m,uid=3128,gid=3128,mode=0700")
	}
	if m.cfg.Egress.ProxyChain.Enabled() {
		create = append(create, "-e", egress.EnvChain+"="+m.cfg.Egress.ProxyChain.Raw())
		if ca == nil {
			create = append(create, "-e", "EGRESS_RELAY=1")
		}
	}
	for _, opt := range m.cfg.SecurityOpts {
		if opt = strings.TrimSpace(opt); opt != "" {
			create = append(create, "--security-opt", opt)
		}
	}
	create = append(create, m.cfg.Egress.Image)
	for _, args := range [][]string{create, {"network", "connect", name, gw}, {"start", gw}} {
		if _, err := step(args...); err != nil {
			return "", err
		}
	}
	var lastErr error
	for range m.gatewayTries {
		_, err := m.run(ctx, "exec", gw, "nft", "list", "table", "inet", "egress")
		if err == nil {
			out, err := step("inspect", "-f", `{{(index .NetworkSettings.Networks "`+name+`").IPAddress}}`, gw)
			if err != nil {
				return "", err
			}
			ip := net.ParseIP(strings.TrimSpace(string(out)))
			if ip == nil || ip.To4() == nil {
				return "", fmt.Errorf("egress gateway %s has no address on %s", gw, name)
			}
			if ca != nil {
				if err := m.installCaptureCA(ctx, gw, ca); err != nil {
					return "", err
				}
			}
			return ip.String(), nil
		}
		lastErr = err
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(m.gatewayPoll):
		}
	}
	logs, _ := m.run(ctx, "logs", "--tail", "5", gw)
	return "", fmt.Errorf("egress gateway %s did not come up (%w): %s", gw, lastErr, strings.TrimSpace(string(logs)))
}

// installCaptureCA gives the gateway's capture proxy its CA and returns once
// the proxy is listening.
func (m *Manager) installCaptureCA(ctx context.Context, gw string, ca *capture.CA) error {
	out, err := m.pipe(ctx, ca.PEM(), "exec", "-i", "-u", "capture", gw, "capture-proxy", "install-ca")
	if err != nil {
		return fmt.Errorf("start the capture proxy in %s: %w: %s", gw, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// EgressDenied lists destinations the engagement's gateway has refused
// recently (the gateway keeps them for two hours).
func (m *Manager) EgressDenied(ctx context.Context, engagementID int64) ([]string, error) {
	if m.cfg.Egress == nil {
		return nil, nil
	}
	out, err := m.run(ctx, "exec", m.Name(engagementID)+"-egress", "nft", "-j", "list", "set", "inet", "egress", "denied4")
	if err != nil {
		return nil, fmt.Errorf("read egress denials: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return parseNftSetElems(out), nil
}

// DrainCapture takes up to limit of the exchanges the engagement's capture
// proxy has recorded, each once, oldest first.
func (m *Manager) DrainCapture(ctx context.Context, engagementID int64, limit int) ([]capture.Exchange, error) {
	if m.cfg.Egress == nil {
		return nil, nil
	}
	out, err := m.run(ctx, "exec", "-u", "capture", m.Name(engagementID)+"-egress",
		"capture-proxy", "drain", "-max", strconv.Itoa(limit))
	if err != nil {
		return nil, fmt.Errorf("drain captured exchanges: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return capture.ParseExchanges(out)
}

// Running lists the engagements whose sandbox this manager has started.
func (m *Manager) Running() []int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]int64, 0, len(m.ready))
	for id := range m.ready {
		out = append(out, id)
	}
	return out
}

// runArgs is the hardened docker run for an engagement container; dns is the
// egress gateway's address, when there is one, and env is set in it.
func (m *Manager) runArgs(engagementID int64, dns string, env ...string) []string {
	name := m.Name(engagementID)
	args := []string{"run", "-d", "--name", name, "--hostname", name,
		"--label", EngagementLabel + "=" + strconv.FormatInt(engagementID, 10),
		"--network", name,
		// Only what scanners need. NET_BIND_SERVICE stays because Kali's nmap
		// carries it as a file capability: exec fails if any file capability is
		// outside the bounding set.
		"--cap-drop", "ALL", "--cap-add", "NET_RAW", "--cap-add", "NET_ADMIN", "--cap-add", "NET_BIND_SERVICE",
		"--security-opt", "no-new-privileges",
		"--pids-limit", strconv.Itoa(m.cfg.PidsLimit), "--memory", m.cfg.Memory,
		"-v", name + "-ws:/workspace", "-e", "HOME=/workspace/home", "-w", "/workspace",
	}
	for _, opt := range m.cfg.SecurityOpts {
		if opt = strings.TrimSpace(opt); opt != "" {
			args = append(args, "--security-opt", opt)
		}
	}
	if dns != "" {
		args = append(args, "--dns", dns)
	}
	for _, kv := range env {
		args = append(args, "-e", kv)
	}
	if m.cfg.ReadOnly {
		args = append(args, "--read-only",
			"--tmpfs", "/tmp:rw,nosuid,nodev,size=1g",
			"--tmpfs", "/run:rw,nosuid,nodev,size=64m",
			"-v", name+"-venv:/opt/venv")
	}
	return append(args, m.cfg.Image, "sleep", "infinity")
}

// Recycle removes the engagement's containers and network but keeps its
// workspace and venv volumes; the next call recreates them under the egress
// policy then in force, for example once a signed Rules of Engagement widens a
// planned engagement. Anything running in the sandbox is stopped.
func (m *Manager) Recycle(ctx context.Context, engagementID int64) error {
	lock := m.lockFor(engagementID)
	lock.Lock()
	defer lock.Unlock()
	m.setReady(engagementID, false)
	return m.teardown(ctx, m.Name(engagementID), false)
}

func (m *Manager) destroyUnlocked(ctx context.Context, name string) error {
	return m.teardown(ctx, name, true)
}

func (m *Manager) teardown(ctx context.Context, name string, volumes bool) error {
	steps := [][]string{
		{"rm", "-f", "-v", name, name + "-egress"},
		{"network", "rm", name},
	}
	if volumes {
		steps = append(steps, []string{"volume", "rm", "-f", name + "-ws", name + "-venv"})
	}
	var errs []error
	for _, args := range steps {
		if out, err := m.run(ctx, args...); err != nil && !notFound(out) {
			errs = append(errs, fmt.Errorf("%s: %w: %s", strings.Join(args[:2], " "), err, strings.TrimSpace(string(out))))
		}
	}
	return errors.Join(errs...)
}

// configFor runs commands in the engagement's container over the base
// transport. Scope is left unset: the engagement's scope comes from its binding.
func (m *Manager) configFor(engagementID int64) Config {
	c := m.cfg.Base
	c.Enabled = true
	c.ContainerName = m.Name(engagementID)
	c.Scope = nil
	return c
}

func (m *Manager) lockFor(engagementID int64) *sync.Mutex {
	m.mu.Lock()
	defer m.mu.Unlock()
	l, ok := m.locks[engagementID]
	if !ok {
		l = &sync.Mutex{}
		m.locks[engagementID] = l
	}
	return l
}

func (m *Manager) isReady(engagementID int64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.ready[engagementID]
}

func (m *Manager) setReady(engagementID int64, ready bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ready {
		m.ready[engagementID] = true
	} else {
		delete(m.ready, engagementID)
	}
}

func notFound(out []byte) bool {
	s := strings.ToLower(string(out))
	return strings.Contains(s, "no such") || strings.Contains(s, "not found")
}

func alreadyExists(out []byte) bool {
	return strings.Contains(strings.ToLower(string(out)), "already exists")
}
