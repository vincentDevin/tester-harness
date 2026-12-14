package serve

import (
	"context"
	"slices"
	"strings"
	"testing"

	"go.uber.org/zap"

	"tester-harness/internal/egress"
	"tester-harness/internal/sandbox"
)

func TestEngagementSandboxesParseOperatorProxyChain(t *testing.T) {
	t.Setenv(egress.EnvChain, "http://u:p@proxy.example:3128,http://proxy2.example")
	base := sandbox.Config{Enabled: true, DockerHost: "tcp://192.0.2.10:2375"}
	s := newEngagementSandboxes(base, zap.NewNop())
	if s == nil {
		t.Fatal("sandboxes not configured")
	}
	if s.proxyErr != nil || !s.proxyChain.Enabled() {
		t.Fatalf("proxy chain = %+v, err = %v", s.proxyChain, s.proxyErr)
	}
	for _, host := range []string{"proxy.example", "proxy2.example"} {
		if !slices.Contains(s.egressHosts, host) {
			t.Errorf("egress hosts %v missing proxy host %q", s.egressHosts, host)
		}
	}
	t.Setenv("SANDBOX_IMAGE", "image:test")
	m, err := s.manager(context.Background())
	if err != nil || m == nil {
		t.Fatalf("manager with proxy chain = %v, %v", m, err)
	}
}

func TestInvalidOperatorProxyChainRefusesSandboxes(t *testing.T) {
	t.Setenv(egress.EnvChain, "socks5://proxy.example")
	base := sandbox.Config{Enabled: true, DockerHost: "tcp://192.0.2.10:2375"}
	s := newEngagementSandboxes(base, zap.NewNop())
	if s == nil {
		t.Fatal("sandboxes not configured")
	}
	if s.proxyErr == nil {
		t.Error("invalid proxy chain was accepted")
	}
	if _, err := s.manager(context.Background()); err == nil || !strings.Contains(err.Error(), egress.EnvChain) {
		t.Errorf("manager error = %v, want %s", err, egress.EnvChain)
	}
}
