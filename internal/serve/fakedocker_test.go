package serve

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"tester-harness/internal/sandbox"
)

// The test binary doubles as a scripted docker CLI: sandbox configs point
// DockerBin at it and DockerHost at a per-test state directory.
const fakeDockerEnv = "TH_SERVE_FAKE_DOCKER"

func TestMain(m *testing.M) {
	if os.Getenv(fakeDockerEnv) != "" {
		// syscall.Exit skips the runtime's exit hooks. A coverage build's
		// hook reports on stderr when it cannot write its data ("...: no such
		// file or directory"), and the sandbox manager reads that in a failed
		// call's output as docker saying the object is already gone.
		syscall.Exit(runFakeDocker(os.Args[1:]))
	}
	os.Setenv(fakeDockerEnv, "1")
	// Race-built children on macOS can print an allocator warning to stderr,
	// which the manager reads with docker's error text when a call fails.
	os.Setenv("MallocNanoZone", "0")
	// Setup keeps its instance key here, not in the package directory.
	keyDir, err := os.MkdirTemp("", "serve-instance-key-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Setenv("HARNESS_INSTANCE_KEY_FILE", filepath.Join(keyDir, "instance-key"))
	code := m.Run()
	_ = os.RemoveAll(keyDir)
	os.Exit(code)
}

// runFakeDocker records each call in <state>/calls.log. Containers are files in
// <state>/running; <state>/fail holds a substring that makes matching calls
// fail; <state>/ps, <state>/image and <state>/denied script command output.
func runFakeDocker(args []string) int {
	if len(args) < 2 || args[0] != "-H" {
		fmt.Fprintln(os.Stderr, "fake docker: missing -H state dir")
		return 2
	}
	state, args := args[1], args[2:]
	line := strings.Join(args, " ")
	if f, err := os.OpenFile(filepath.Join(state, "calls.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
		fmt.Fprintln(f, line)
		f.Close()
	}
	if fail, err := os.ReadFile(filepath.Join(state, "fail")); err == nil && strings.Contains(line, strings.TrimSpace(string(fail))) {
		fmt.Fprintln(os.Stderr, "boom")
		return 1
	}
	read := func(name string) string {
		b, _ := os.ReadFile(filepath.Join(state, name))
		return string(b)
	}
	switch {
	case len(args) >= 4 && args[0] == "inspect" && args[2] == "{{.State.Running}}":
		if _, err := os.Stat(filepath.Join(state, "running", args[3])); err != nil {
			fmt.Fprintln(os.Stderr, "Error: No such object: "+args[3])
			return 1
		}
		fmt.Println("true")
	case len(args) >= 4 && args[0] == "inspect" && args[2] == "{{.Config.Image}}":
		img := read("image")
		if img == "" {
			fmt.Fprintln(os.Stderr, "Error: No such object: "+args[3])
			return 1
		}
		fmt.Println(strings.TrimSpace(img))
	case args[0] == "inspect":
		fmt.Println("192.0.2.2")
	case args[0] == "run":
		for i, a := range args {
			if a == "--name" {
				_ = os.MkdirAll(filepath.Join(state, "running"), 0o700)
				_ = os.WriteFile(filepath.Join(state, "running", args[i+1]), nil, 0o600)
			}
		}
	case args[0] == "rm":
		for _, n := range args[3:] {
			_ = os.Remove(filepath.Join(state, "running", n))
		}
	case args[0] == "ps":
		fmt.Print(read("ps"))
	case len(args) > 3 && args[0] == "exec" && args[3] == "-j":
		fmt.Print(read("denied"))
	case len(args) > 3 && args[0] == "exec" && args[3] == "tmux":
		out := read("tmux")
		if out == "" {
			fmt.Fprintln(os.Stderr, "no server running on /tmp/tmux-0/default")
			return 1
		}
		fmt.Print(out)
	}
	return 0
}

// A failed call prints only its own error, so the manager cannot read it as
// docker saying the object is gone. Under a coverage build with nowhere to
// write its data, the exit would otherwise add "no such file or directory".
func TestFakeDockerPrintsOnlyItsError(t *testing.T) {
	t.Parallel()
	base, state := fakeDocker(t)
	fakeDockerSet(t, state, "fail", "network rm")
	cmd := exec.Command(base.DockerBin, "-H", state, "network", "rm", "th-eng-1")
	cmd.Env = append(os.Environ(), "GOCOVERDIR="+filepath.Join(t.TempDir(), "missing"))
	out, err := cmd.CombinedOutput()
	if err == nil || strings.TrimSpace(string(out)) != "boom" {
		t.Errorf("a failed call printed %q (err %v)", out, err)
	}
}

// fakeDocker returns a sandbox config backed by the scripted docker, plus its
// state directory.
func fakeDocker(t *testing.T) (sandbox.Config, string) {
	t.Helper()
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	state := t.TempDir()
	return sandbox.Config{
		Enabled:       true,
		Transport:     sandbox.TransportDocker,
		DockerBin:     bin,
		DockerHost:    state,
		ContainerName: "shared-sandbox",
	}, state
}

func fakeDockerCalls(t *testing.T, state string) []string {
	t.Helper()
	b, _ := os.ReadFile(filepath.Join(state, "calls.log"))
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

func fakeDockerSet(t *testing.T, state, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(state, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func callsMatching(calls []string, sub string) []string {
	var out []string
	for _, c := range calls {
		if strings.Contains(c, sub) {
			out = append(out, c)
		}
	}
	return out
}
