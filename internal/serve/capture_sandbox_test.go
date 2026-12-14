package serve

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"tester-harness/internal/sandbox"
)

// boundCapturing is an engagement whose signed RoE turns HTTP capture on.
func boundCapturing(t *testing.T, id int64, held bool) context.Context {
	t.Helper()
	scope := []byte(`{"hostnames":["app.example.com"],"cidrs":["198.51.100.0/24"]}`)
	ctx, err := sandbox.BindEngagement(context.Background(), id, "", "app.example.com", scope,
		sandbox.EngagementState{Held: held, RoE: sandbox.RoERef{RoEID: 1, HTTPCapture: true}})
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}

func TestEgressPolicyFollowsTheCaptureClause(t *testing.T) {
	t.Parallel()
	if p := egressPolicy(bound(t, 3, false), nil); p.Capture {
		t.Error("capture without the clause")
	}
	if p := egressPolicy(boundCapturing(t, 3, false), nil); !p.Capture || len(p.CIDRs) == 0 {
		t.Errorf("signed with capture = %+v", p)
	}
	if p := egressPolicy(boundCapturing(t, 3, true), nil); !p.Capture || len(p.CIDRs) != 0 {
		t.Errorf("held with capture = %+v: capture follows the clause, the scope stays withheld", p)
	}
}

// Not parallel: sets process env.
func TestRouterCapturesWithTheInstanceCA(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HARNESS_INSTANCE_KEY_FILE", filepath.Join(dir, "instance-key"))
	s, state, logs := testSandboxes(t)
	fakeDockerSet(t, state, "image", "img")
	router := s.router()
	if _, err := router(boundCapturing(t, 9, false), 9, true); err != nil {
		t.Fatalf("%v\n%s", err, strings.Join(fakeDockerCalls(t, state), "\n"))
	}
	calls := fakeDockerCalls(t, state)
	if gw := strings.Join(callsMatching(calls, "create --name th-eng-9-egress"), ""); !strings.Contains(gw, "EGRESS_CAPTURE=1") {
		t.Errorf("gateway args %q do not capture", gw)
	}
	if len(callsMatching(calls, "exec -i -u capture th-eng-9-egress capture-proxy install-ca")) != 1 {
		t.Errorf("the proxy was not given its CA: %q", calls)
	}
	if run := strings.Join(callsMatching(calls, "run -d --name th-eng-9"), ""); !strings.Contains(run, "HTTPS_PROXY=http://192.0.2.2:3128") {
		t.Errorf("the sandbox is not pointed at the proxy: %q", run)
	}
	if info, err := os.Stat(filepath.Join(dir, "capture-ca.pem")); err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o600) {
		t.Errorf("the capture CA beside the instance key: %v, %v", info, err)
	}

	if _, err := router(boundCapturing(t, 10, false), 10, true); err != nil {
		t.Fatal(err)
	}
	if n := logs.FilterMessage("Generated the capture CA").Len(); n != 1 {
		t.Errorf("the CA was generated %d times, want once", n)
	}
}

// Not parallel: sets process env.
func TestRouterCaptureCAUnusable(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HARNESS_CAPTURE_CA_FILE", filepath.Join(file, "capture-ca.pem"))
	s, state, _ := testSandboxes(t)
	fakeDockerSet(t, state, "image", "img")
	if _, err := s.router()(boundCapturing(t, 11, false), 11, true); err == nil || !strings.Contains(err.Error(), "the capture CA") {
		t.Errorf("an unusable CA path = %v", err)
	}
}

// Not parallel: sets process env.
func TestRouterWarnsWhenCaptureCannotRun(t *testing.T) {
	t.Setenv("SANDBOX_IMAGE", "img")
	t.Setenv("SANDBOX_EGRESS", "false")
	s, state, logs := testSandboxes(t)
	router := s.router()
	for range 2 {
		if _, err := router(boundCapturing(t, 12, false), 12, true); err != nil {
			t.Fatal(err)
		}
	}
	if n := logs.FilterMessageSnippet("ask for HTTP capture").Len(); n != 1 {
		t.Errorf("warned %d times, want once", n)
	}
	if run := strings.Join(callsMatching(fakeDockerCalls(t, state), "run -d --name th-eng-12"), ""); strings.Contains(run, "PROXY") {
		t.Errorf("a sandbox without a gateway was pointed at a proxy: %q", run)
	}
}

func TestSandboxesDrainBeforeTheManager(t *testing.T) {
	t.Parallel()
	s, _, _ := testSandboxes(t)
	if got, err := s.drain(context.Background(), 1, 10); got != nil || err != nil {
		t.Errorf("drain before the manager = %v, %v", got, err)
	}
}

// Release and recycle take what the capture proxy holds before the gateway
// goes; draining reaches the built manager.
func TestSandboxesFlushBeforeTeardown(t *testing.T) {
	t.Parallel()
	s, state, _ := testSandboxes(t)
	fakeDockerSet(t, state, "image", "img")
	var flushed []int64
	s.flush = func(id int64) { flushed = append(flushed, id) }
	if _, err := s.router()(bound(t, 13, false), 13, true); err != nil {
		t.Fatal(err)
	}
	if got, err := s.drain(context.Background(), 13, 10); err != nil || len(got) != 0 {
		t.Errorf("drain through the manager = %v, %v", got, err)
	}
	s.recycle(context.Background(), 13)
	s.release(context.Background(), 13)
	if len(flushed) != 2 || flushed[0] != 13 || flushed[1] != 13 {
		t.Errorf("flushed %v, want before the recycle and the release", flushed)
	}
}
