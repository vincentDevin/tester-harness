package sandbox

import (
	"context"
	"os"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestCommandAndShellCommandPassEnvironment(t *testing.T) {
	ctx := context.Background()
	// Local transport inherits os.Environ and adds cfg.Env (a POSIX shell is
	// not guaranteed on Windows runners).
	if runtime.GOOS != "windows" {
		cmd := Command(ctx, Config{Env: []string{"HARNESS_TEST_FOO=bar"}}, "sh", "-c", "printf %s \"$HARNESS_TEST_FOO\"")
		out, err := cmd.Output()
		if err != nil || string(out) != "bar" {
			t.Fatalf("local Command env = %q, %v", out, err)
		}
		shCmd := ShellCommand(ctx, Config{Env: []string{"HARNESS_TEST_FOO=baz"}}, "sh", "printf %s \"$HARNESS_TEST_FOO\"", "")
		out, err = shCmd.Output()
		if err != nil || string(out) != "baz" {
			t.Fatalf("local ShellCommand env = %q, %v", out, err)
		}
		if os.Getenv("HARNESS_TEST_FOO") != "" {
			t.Error("cfg.Env leaked into the test process environment")
		}
	}
	// Docker transport passes -e flags before the container name.
	cfg := Config{Enabled: true, ContainerName: "box", Env: []string{"A=1", "B=two words"}}
	got := Command(ctx, cfg, "probe", "--x").Args
	want := []string{"docker", "exec", "--interactive=false", "-e", "A=1", "-e", "B=two words", "box", "probe", "--x"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("docker Command args = %v, want %v", got, want)
	}
	gotSh := ShellCommand(ctx, cfg, "bash", "echo hi", "/workspace").Args
	wantSh := []string{"docker", "exec", "--interactive=false", "-w", "/workspace", "-e", "A=1", "-e", "B=two words", "box", "bash", "-c", "echo hi"}
	if !reflect.DeepEqual(gotSh, wantSh) {
		t.Errorf("docker ShellCommand args = %v, want %v", gotSh, wantSh)
	}
	// TCP transport uses the same docker exec command shape.
	tcp := Command(ctx, Config{Enabled: true, DockerHost: "tcp://192.0.2.9:2376", ContainerName: "box", Env: []string{"A=1"}}, "probe")
	if joined := strings.Join(tcp.Args, "|"); !strings.Contains(joined, "exec|--interactive=false|-e|A=1|box|probe") {
		t.Errorf("tcp Command args = %v", tcp.Args)
	}
}

func TestSSHCommandsPassEnvironment(t *testing.T) {
	base := Config{
		Enabled: true, Transport: TransportSSH,
		SSHHost: "host.example.test", SSHUser: "ops", SSHKnownHosts: "/tmp/known_hosts", SSHIdentityFile: "/tmp/id_ed25519",
		Env: []string{"A=1", "B=two words"},
	}
	cmd := Command(context.Background(), base, "probe", "--x")
	joined := strings.Join(cmd.Args, " ")
	if !strings.Contains(joined, "-- env A=1 'B=two words' probe --x") {
		t.Errorf("ssh Command args = %q", joined)
	}
	sh := ShellCommand(context.Background(), base, "sh", "echo hi", "/workspace")
	joined = strings.Join(sh.Args, " ")
	if !strings.Contains(joined, "-- env A=1 'B=two words' sh -c") || !strings.Contains(joined, "cd /workspace && echo hi") {
		t.Errorf("ssh ShellCommand args = %q", joined)
	}
	// Incomplete SSH config still fails closed.
	bad := Command(context.Background(), Config{Transport: TransportSSH, Env: []string{"A=1"}}, "id")
	if err := bad.Start(); err == nil || !strings.Contains(err.Error(), "ssh transport config incomplete") {
		t.Errorf("incomplete ssh command = %v", err)
	}
}
