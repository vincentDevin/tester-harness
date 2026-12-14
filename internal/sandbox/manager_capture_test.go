package sandbox

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"tester-harness/internal/capture"
)

// piped records the commands run with stdin, and what each was given.
type piped struct {
	mu     sync.Mutex
	calls  []string
	stdin  map[string]string
	failOn string
}

func (p *piped) pipe(_ context.Context, stdin []byte, args ...string) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	line := strings.Join(args, " ")
	p.calls = append(p.calls, line)
	p.stdin[line] = string(stdin)
	if p.failOn != "" && strings.Contains(line, p.failOn) {
		return []byte("no such command"), errors.New("exit status 127")
	}
	return nil, nil
}

func newCaptureManager(t *testing.T, caErr error) (*Manager, *fakeDocker, *piped) {
	t.Helper()
	m, f := newTestManager(t, true)
	ca, err := capture.NewCA("test capture CA", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	m.cfg.Egress = &EgressConfig{Image: "egress:test", CaptureCA: func() (*capture.CA, error) { return ca, caErr }}
	m.gatewayPoll = time.Millisecond
	p := &piped{stdin: map[string]string{}}
	m.pipe = p.pipe
	return m, f, p
}

// A capturing sandbox's gateway runs the proxy with the CA's key; the sandbox
// is pointed at it and trusts only the certificate.
func TestManagerCapturePointsTheSandboxAtItsGateway(t *testing.T) {
	m, f, p := newCaptureManager(t, nil)
	if _, err := m.Ensure(context.Background(), 5, EgressPolicy{CIDRs: []string{"192.0.2.0/24"}, Capture: true}); err != nil {
		t.Fatal(err)
	}
	calls := strings.Join(f.calls, "\n")
	for _, want := range []string{
		"-e EGRESS_CAPTURE=1",
		"--tmpfs /run/capture:rw,noexec,nosuid,nodev,size=128m,uid=3128,gid=3128,mode=0700",
		"-e HTTPS_PROXY=http://10.88.0.2:3128", "-e http_proxy=http://10.88.0.2:3128",
		"-e NO_PROXY=localhost,127.0.0.1,::1",
		"-e SSL_CERT_FILE=" + captureBundle, "-e REQUESTS_CA_BUNDLE=" + captureBundle, "-e CURL_CA_BUNDLE=" + captureBundle,
	} {
		if !strings.Contains(calls, want) {
			t.Errorf("missing %q in:\n%s", want, calls)
		}
	}
	install := "exec -i -u capture th-eng-5-egress capture-proxy install-ca"
	if !strings.Contains(p.stdin[install], "PRIVATE KEY") {
		t.Errorf("the gateway was not given the CA: %q", p.calls)
	}
	var bundle string
	for _, c := range p.calls {
		if strings.HasPrefix(c, "exec -i th-eng-5 sh -c") && strings.HasSuffix(c, "> "+captureBundle) {
			bundle = p.stdin[c]
		}
	}
	if !strings.Contains(bundle, "CERTIFICATE") || strings.Contains(bundle, "PRIVATE KEY") {
		t.Errorf("the sandbox must get the certificate alone, got %q", bundle)
	}
	if p.calls[0] != install {
		t.Errorf("the CA must be installed before the sandbox exists: %q", p.calls)
	}
}

// Without the clause, or without a CA source, nothing about capture appears.
func TestManagerWithoutCaptureIsUnchanged(t *testing.T) {
	for name, setup := range map[string]func(m *Manager) EgressPolicy{
		"not asked":    func(*Manager) EgressPolicy { return EgressPolicy{} },
		"no CA source": func(m *Manager) EgressPolicy { m.cfg.Egress.CaptureCA = nil; return EgressPolicy{Capture: true} },
	} {
		m, f, p := newCaptureManager(t, nil)
		if _, err := m.Ensure(context.Background(), 6, setup(m)); err != nil {
			t.Fatal(name, err)
		}
		calls := strings.Join(f.calls, "\n")
		if strings.Contains(calls, "EGRESS_CAPTURE") || strings.Contains(calls, "PROXY") || strings.Contains(calls, "/run/capture") || len(p.calls) != 0 {
			t.Errorf("%s: capture leaked in:\n%s\npiped %q", name, calls, p.calls)
		}
	}
}

// A capture that cannot start fails the sandbox and cleans up what it made.
func TestManagerCaptureFailures(t *testing.T) {
	m, f, _ := newCaptureManager(t, errors.New("disk full"))
	if _, err := m.Ensure(context.Background(), 7, EgressPolicy{Capture: true}); err == nil || !strings.Contains(err.Error(), "the capture CA: disk full") {
		t.Errorf("a CA that cannot load = %v", err)
	}
	if !strings.Contains(strings.Join(f.calls, "\n"), "rm -f -v th-eng-7") {
		t.Error("a failed create should clean up")
	}

	for _, step := range []string{"install-ca", "sh -c"} {
		m, f, p := newCaptureManager(t, nil)
		p.failOn = step
		_, err := m.Ensure(context.Background(), 8, EgressPolicy{Capture: true})
		if err == nil || !strings.Contains(err.Error(), "no such command") {
			t.Errorf("%s failing = %v", step, err)
		}
		if !strings.Contains(strings.Join(f.calls, "\n"), "rm -f -v th-eng-8") {
			t.Errorf("%s failing should clean up", step)
		}
	}
}

// A drain takes what the gateway's proxy spooled; without a gateway there is
// nothing to take.
func TestManagerDrainCapture(t *testing.T) {
	m, f, _ := newCaptureManager(t, nil)
	f.drained = `{"id":"a","host":"app.example.com","status":200}` + "\n" + `{"id":"b","host":"app.example.com","tunnelled":true}` + "\n"
	got, err := m.DrainCapture(context.Background(), 3, 50)
	if err != nil || len(got) != 2 || got[0].ID != "a" || !got[1].Tunnelled {
		t.Fatalf("drain = %+v, %v", got, err)
	}
	if !strings.Contains(strings.Join(f.calls, "\n"), "exec -u capture th-eng-3-egress capture-proxy drain -max 50") {
		t.Errorf("calls = %q", f.calls)
	}
	f.drained = "not json\n"
	if _, err := m.DrainCapture(context.Background(), 3, 50); err == nil {
		t.Error("a malformed drain was taken")
	}
	f.failOn = "exec -u capture"
	if _, err := m.DrainCapture(context.Background(), 3, 50); err == nil || !strings.Contains(err.Error(), "drain captured exchanges") {
		t.Errorf("a failed drain = %v", err)
	}
	plain, _ := newTestManager(t, false)
	if got, err := plain.DrainCapture(context.Background(), 3, 50); got != nil || err != nil {
		t.Errorf("without a gateway = %v, %v", got, err)
	}
}
