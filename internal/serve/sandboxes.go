package serve

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"

	"tester-harness/internal/capture"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/egress"
	"tester-harness/internal/events"
	"tester-harness/internal/instancekey"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
)

// engagementSandboxes gives each engagement its own sandbox container (#91).
// The manager is built on first use, so a Docker daemon that starts after the
// harness still works; until it can be built, execution in an engagement is
// refused rather than falling back to the shared sandbox.
type engagementSandboxes struct {
	base        sandbox.Config
	egressHosts []string
	log         *zap.Logger

	mu       sync.Mutex
	m        *sandbox.Manager
	noEgress bool

	proxyChain egress.Chain
	proxyErr   error

	caMu sync.Mutex
	ca   *capture.CA
	// flush takes what an engagement's capture proxy holds before its
	// gateway is torn down; set before any call runs.
	flush func(engagementID int64)
	// uncaptured are the engagements already warned that their signed
	// capture cannot run.
	uncaptured sync.Map
}

// newEngagementSandboxes returns nil when engagements share one sandbox: the
// SANDBOX_PER_ENGAGEMENT=false opt-out, or a transport that is not a docker
// engine (an operator-managed ssh box, or the opted-in local host).
func newEngagementSandboxes(base sandbox.Config, log *zap.Logger) *engagementSandboxes {
	if t := sandbox.DeriveTransport(base); t != sandbox.TransportDocker && t != sandbox.TransportTCP {
		return nil
	}
	if !envBool("SANDBOX_PER_ENGAGEMENT", true) {
		log.Warn("SANDBOX_PER_ENGAGEMENT=false: all engagements share one sandbox container, so anything one engagement leaves behind reaches the next")
		return nil
	}
	hosts := splitList(os.Getenv("SANDBOX_EGRESS_ALLOW_HOSTS"))
	chain, err := egress.ParseEnv()
	if err != nil {
		log.Error("Invalid operator egress proxy chain", zap.Error(err))
	} else if chain.Enabled() {
		log.Info("Operator egress proxy chain configured", zap.String("chain", chain.String()))
		hosts = append(hosts, chain.Hostnames()...)
	}
	return &engagementSandboxes{base: base, log: log, egressHosts: hosts, proxyChain: chain, proxyErr: err}
}

func (s *engagementSandboxes) manager(ctx context.Context) (*sandbox.Manager, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m != nil {
		return s.m, nil
	}
	if s.proxyErr != nil {
		return nil, s.proxyErr
	}
	image := strings.TrimSpace(os.Getenv("SANDBOX_IMAGE"))
	if image == "" {
		resolved, err := sharedSandboxImage(ctx, s.base)
		if err != nil {
			return nil, fmt.Errorf("set SANDBOX_IMAGE or start the shared sandbox container (%w)", err)
		}
		image = resolved
	}
	var egress *sandbox.EgressConfig
	if envBool("SANDBOX_EGRESS", true) {
		image := strings.TrimSpace(os.Getenv("SANDBOX_EGRESS_IMAGE"))
		if image == "" {
			image = "tester-harness-egress"
		}
		egress = &sandbox.EgressConfig{Image: image, AllowHosts: s.egressHosts, CaptureCA: s.captureCA, ProxyChain: s.proxyChain}
	} else {
		s.noEgress = true
		s.log.Warn("SANDBOX_EGRESS=false: engagement sandboxes can reach any address, including private ranges, cloud metadata and the host")
	}
	m, err := sandbox.NewManager(sandbox.ManagerConfig{
		Base:         s.base,
		Image:        image,
		Memory:       strings.TrimSpace(os.Getenv("SANDBOX_MEMORY")),
		PidsLimit:    envInt("SANDBOX_PIDS_LIMIT", 0),
		ReadOnly:     envBool("SANDBOX_READ_ONLY", true),
		SecurityOpts: splitList(os.Getenv("SANDBOX_SECURITY_OPT")),
		Egress:       egress,
	})
	if err != nil {
		return nil, err
	}
	s.m = m
	s.log.Info("Per-engagement sandboxes enabled", zap.String("image", image))
	return m, nil
}

func (s *engagementSandboxes) egressOff() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.noEgress
}

// captureCA is the per-install CA the capture proxies intercept HTTPS with,
// created beside the instance key on first use (HARNESS_CAPTURE_CA_FILE
// moves it).
func (s *engagementSandboxes) captureCA() (*capture.CA, error) {
	s.caMu.Lock()
	defer s.caMu.Unlock()
	if s.ca != nil {
		return s.ca, nil
	}
	path := os.Getenv("HARNESS_CAPTURE_CA_FILE")
	if path == "" {
		path = filepath.Join(filepath.Dir(instancekey.Path()), "capture-ca.pem")
	}
	ca, created, err := capture.LoadOrCreateCA(path, "tester-harness capture CA", time.Now())
	if err != nil {
		return nil, err
	}
	if created {
		s.log.Info("Generated the capture CA", zap.String("path", path))
	}
	s.ca = ca
	return ca, nil
}

// drain takes the exchanges an engagement's capture proxy recorded; there are
// none before the manager is built.
func (s *engagementSandboxes) drain(ctx context.Context, engagementID int64, limit int) ([]capture.Exchange, error) {
	m := s.built()
	if m == nil {
		return nil, nil
	}
	return m.DrainCapture(ctx, engagementID, limit)
}

// built returns the manager if it has been built, without building it.
func (s *engagementSandboxes) built() *sandbox.Manager {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m
}

// watchEgress publishes every destination an engagement's gateway refuses as a
// scope_violation (rule egress_denied), once per engagement and destination.
func (s *engagementSandboxes) watchEgress(ctx context.Context, bus events.Bus, every time.Duration) {
	if bus == nil {
		return
	}
	seen := map[int64]map[string]bool{}
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		m := s.built()
		if m == nil {
			continue
		}
		running := map[int64]bool{}
		for _, id := range m.Running() {
			running[id] = true
			denied, err := m.EgressDenied(ctx, id)
			if err != nil {
				continue
			}
			publishNewDenials(bus, seen, id, denied)
		}
		for id := range seen {
			if !running[id] {
				delete(seen, id)
			}
		}
	}
}

func publishNewDenials(bus events.Bus, seen map[int64]map[string]bool, engagementID int64, denied []string) {
	if seen[engagementID] == nil {
		seen[engagementID] = map[string]bool{}
	}
	for _, addr := range denied {
		if seen[engagementID][addr] {
			continue
		}
		seen[engagementID][addr] = true
		publishDurable(context.Background(), bus, events.ActivityEvent{
			Type:         events.TypeScopeViolation,
			Source:       events.SourceSystem,
			ToolName:     "egress-gateway",
			Status:       events.StatusFailed,
			EngagementID: engagementID,
			Title:        "egress denied: " + addr,
			Severity:     "high",
			Payload:      map[string]any{"rule": "egress_denied", "destination": addr},
		})
	}
}

// sharedSandboxImage is the image of the configured shared sandbox container.
func sharedSandboxImage(ctx context.Context, base sandbox.Config) (string, error) {
	bin, name := base.DockerBin, base.ContainerName
	if bin == "" {
		bin = "docker"
	}
	if name == "" {
		name = "tester-harness-sandbox"
	}
	args := []string{"inspect", "-f", "{{.Config.Image}}", name}
	if base.DockerHost != "" {
		args = append([]string{"-H", base.DockerHost}, args...)
	}
	out, err := exec.CommandContext(ctx, bin, args...).Output() //nolint:gosec // G204: the docker CLI with the operator's configured host and names
	if err != nil {
		return "", fmt.Errorf("inspect %s: %w", name, err)
	}
	return strings.TrimSpace(string(out)), nil
}

// router places each call in its engagement's sandbox. An explicit per-call
// sandbox (a named zone) wins; control-plane tools only attach to a sandbox
// that already exists.
func (s *engagementSandboxes) router() mcp.SandboxRouter {
	return func(ctx context.Context, engagementID int64, create bool) (context.Context, error) {
		if engagementID <= 0 {
			return ctx, nil
		}
		if _, explicit := sandbox.ConfigFromContext(ctx); explicit {
			return ctx, nil
		}
		m, err := s.manager(ctx)
		if err != nil {
			if !create {
				return ctx, nil
			}
			return ctx, fmt.Errorf("engagement %d runs in its own sandbox, which is unavailable: %w", engagementID, err)
		}
		if !create {
			if cfg, ok := m.Lookup(ctx, engagementID); ok {
				return sandbox.WithConfig(ctx, cfg), nil
			}
			return ctx, nil
		}
		policy := egressPolicy(ctx, s.egressHosts)
		if policy.Capture && s.egressOff() {
			if _, warned := s.uncaptured.LoadOrStore(engagementID, true); !warned {
				s.log.Warn("The signed Rules of Engagement ask for HTTP capture, which runs in the egress gateway (SANDBOX_EGRESS=false): this engagement's traffic is not captured",
					zap.Int64("engagement_id", engagementID))
			}
		}
		cfg, err := m.Ensure(ctx, engagementID, policy)
		if err != nil {
			return ctx, fmt.Errorf("engagement %d sandbox: %w", engagementID, err)
		}
		return sandbox.WithConfig(ctx, cfg), nil
	}
}

// release removes a finished engagement's sandbox.
func (s *engagementSandboxes) release(ctx context.Context, engagementID int64) {
	m, err := s.manager(ctx)
	if err != nil {
		return
	}
	if s.flush != nil {
		s.flush(engagementID)
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	if err := m.Destroy(ctx, engagementID); err != nil {
		s.log.Warn("Could not remove the finished engagement's sandbox",
			zap.Int64("engagement_id", engagementID), zap.Error(err))
		return
	}
	s.log.Info("Removed the finished engagement's sandbox", zap.Int64("engagement_id", engagementID))
}

// recycle rebuilds an engagement's sandbox under its current egress policy,
// keeping its workspace: the next call recreates the containers and gateway.
func (s *engagementSandboxes) recycle(ctx context.Context, engagementID int64) {
	m, err := s.manager(ctx)
	if err != nil {
		return
	}
	if s.flush != nil {
		s.flush(engagementID)
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	if err := m.Recycle(ctx, engagementID); err != nil {
		s.log.Warn("Could not rebuild the engagement's sandbox; it keeps its previous egress policy",
			zap.Int64("engagement_id", engagementID), zap.Error(err))
	}
}

// reap removes sandboxes left behind by engagements that are no longer in
// progress (a restart or crash between finish and cleanup).
func (s *engagementSandboxes) reap(ctx context.Context, engagements *pgdb.Engagements) {
	m, err := s.manager(ctx)
	if err != nil || engagements == nil {
		return
	}
	active := func(ctx context.Context, id int64) bool {
		e, err := engagements.Get(ctx, id)
		return err == nil && e.Status == "in_progress"
	}
	n, err := m.Reap(ctx, active)
	if err != nil {
		s.log.Warn("Could not reap every orphaned engagement sandbox", zap.Error(err))
	}
	if n > 0 {
		s.log.Info("Reaped orphaned engagement sandboxes", zap.Int("removed", n))
	}
}

func splitList(raw string) []string {
	var out []string
	for _, v := range strings.Split(raw, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// egressPolicy is what the engagement's sandbox may reach: its scope and
// target, plus the operator's hosts. While the engagement is planned (its Rules
// of Engagement unsigned) or held by the operator it reaches only the
// operator's hosts, never the target.
//
// HTTP capture follows the signed RoE's evidence clause either way.
func egressPolicy(ctx context.Context, operatorHosts []string) sandbox.EgressPolicy {
	var policy sandbox.EgressPolicy
	if held, _ := sandbox.HeldFromContext(ctx); held || sandbox.PlannedFromContext(ctx) {
		policy = sandbox.EgressPolicyFor(sandbox.Scope{}, "", operatorHosts)
	} else {
		scope, _ := sandbox.ScopeFromContext(ctx)
		_, _, target := sandbox.AttributionFromContext(ctx)
		policy = sandbox.EgressPolicyFor(scope, target, operatorHosts)
	}
	policy.Capture = sandbox.RoEFromContext(ctx).HTTPCapture
	return policy
}
