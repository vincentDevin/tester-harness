package sandbox

import (
	"context"
	"strings"
	"testing"

	"tester-harness/internal/egress"
)

func TestManagerOperatorProxyChainWithoutCaptureRunsRelay(t *testing.T) {
	m, f := newEgressManager(t)
	chain, err := egress.Parse("http://u:p@proxy.example:3128,https://proxy2.example")
	if err != nil {
		t.Fatal(err)
	}
	m.cfg.Egress.ProxyChain = chain
	if _, err := m.Ensure(context.Background(), 21, EgressPolicy{CIDRs: []string{"198.51.100.0/24"}}); err != nil {
		t.Fatal(err)
	}
	calls := strings.Join(f.calls, "\n")
	for _, want := range []string{
		"-e HARNESS_EGRESS_PROXY_CHAIN=http://u:p@proxy.example:3128,https://proxy2.example",
		"-e EGRESS_RELAY=1",
		"-e HTTP_PROXY=http://10.88.0.2:3128", "-e HTTPS_PROXY=http://10.88.0.2:3128",
		"-e ALL_PROXY=http://10.88.0.2:3128", "-e http_proxy=http://10.88.0.2:3128",
		"-e NO_PROXY=localhost,127.0.0.1,::1",
	} {
		if !strings.Contains(calls, want) {
			t.Errorf("missing %q in:\n%s", want, calls)
		}
	}
	if strings.Contains(calls, "EGRESS_CAPTURE") || strings.Contains(calls, "SSL_CERT_FILE") {
		t.Errorf("capture leaked into chain relay sandbox:\n%s", calls)
	}
	if strings.Contains(calls, "-e HARNESS_EGRESS_PROXY_CHAIN=http://u:p@proxy.example:3128,https://proxy2.example") &&
		strings.Count(calls, "HARNESS_EGRESS_PROXY_CHAIN") != 1 {
		t.Errorf("chain env should be set on the gateway only, got:\n%s", calls)
	}
}

func TestManagerOperatorProxyChainWithCaptureChainsUpstream(t *testing.T) {
	m, f, _ := newCaptureManager(t, nil)
	chain, err := egress.Parse("http://u:p@proxy.example:3128")
	if err != nil {
		t.Fatal(err)
	}
	m.cfg.Egress.ProxyChain = chain
	if _, err := m.Ensure(context.Background(), 22, EgressPolicy{CIDRs: []string{"198.51.100.0/24"}, Capture: true}); err != nil {
		t.Fatal(err)
	}
	calls := strings.Join(f.calls, "\n")
	for _, want := range []string{
		"-e EGRESS_CAPTURE=1",
		"-e HARNESS_EGRESS_PROXY_CHAIN=http://u:p@proxy.example:3128",
		"-e HTTPS_PROXY=http://10.88.0.2:3128",
	} {
		if !strings.Contains(calls, want) {
			t.Errorf("missing %q in:\n%s", want, calls)
		}
	}
	if strings.Contains(calls, "EGRESS_RELAY") {
		t.Errorf("capture mode must not run the relay:\n%s", calls)
	}
}
