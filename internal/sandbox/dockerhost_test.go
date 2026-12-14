package sandbox

import (
	"context"
	"errors"
	"reflect"
	"testing"
)

// v3 MR-B0: a per-agent sandbox can target a remote Docker daemon via the
// global `-H <host>` flag, which must precede the `exec` subcommand.

func TestCommand_Sandboxed_DockerHost(t *testing.T) {
	cfg := Config{Enabled: true, DockerHost: "ssh://deploy@node2"}
	cmd := Command(context.Background(), cfg, "nmap", "-p", "80", "example.com")
	want := []string{"docker", "-H", "ssh://deploy@node2", "exec", "--interactive=false", "tester-harness-sandbox", "nmap", "-p", "80", "example.com"}
	if !reflect.DeepEqual(cmd.Args, want) {
		t.Fatalf("Args = %v, want %v", cmd.Args, want)
	}
}

func TestShellCommand_Sandboxed_DockerHost(t *testing.T) {
	cfg := Config{Enabled: true, DockerHost: "tcp://10.0.0.9:2376", ContainerName: "tester-harness-sandbox-abc"}
	cmd := ShellCommand(context.Background(), cfg, "bash", "ls", "/workspace")
	want := []string{"docker", "-H", "tcp://10.0.0.9:2376", "exec", "--interactive=false", "-w", "/workspace", "tester-harness-sandbox-abc", "bash", "-c", "ls"}
	if !reflect.DeepEqual(cmd.Args, want) {
		t.Fatalf("Args = %v, want %v", cmd.Args, want)
	}
}

// Empty DockerHost must be byte-for-byte identical to the pre-v3 local path.
func TestCommand_Sandboxed_NoDockerHost_Unchanged(t *testing.T) {
	cmd := Command(context.Background(), Config{Enabled: true}, "id")
	want := []string{"docker", "exec", "--interactive=false", "tester-harness-sandbox", "id"}
	if !reflect.DeepEqual(cmd.Args, want) {
		t.Fatalf("Args = %v, want %v", cmd.Args, want)
	}
}

// TestCommand_ExplicitDockerTransport_EqualsDerived proves that pinning
// Transport explicitly produces byte-identical argv to relying on the derived
// (Transport unset) encoding — the F0 acceptance bar that no existing path moves.
func TestCommand_ExplicitDockerTransport_EqualsDerived(t *testing.T) {
	derived := Command(context.Background(), Config{Enabled: true, DockerHost: "ssh://deploy@node2"}, "nmap", "-p", "80")
	explicit := Command(context.Background(), Config{Enabled: true, DockerHost: "ssh://deploy@node2", Transport: TransportDocker}, "nmap", "-p", "80")
	if !reflect.DeepEqual(explicit.Args, derived.Args) {
		t.Fatalf("explicit Transport argv = %v, want derived %v", explicit.Args, derived.Args)
	}
}

// TestCommand_SSHTransport_IncompleteFailsClosed: an ssh transport with no
// connection fields fails closed via Start (ErrSSHConfigIncomplete) rather than
// a panic or a silent native fallback. The fully-configured argv is covered in
// ssh_test.go.
func TestCommand_SSHTransport_IncompleteFailsClosed(t *testing.T) {
	cmd := Command(context.Background(), Config{Enabled: true, Transport: TransportSSH}, "id")
	if err := cmd.Start(); !errors.Is(err, ErrSSHConfigIncomplete) {
		t.Fatalf("ssh Command Start() = %v, want ErrSSHConfigIncomplete", err)
	}
}

// TestCommand_TCPTransport_RemoteDockerArgv proves the tcp transport (remote
// docker daemon) produces the same `docker -H ... exec` argv as the derived path.
func TestCommand_TCPTransport_RemoteDockerArgv(t *testing.T) {
	tcp := Command(context.Background(), Config{Enabled: true, DockerHost: "tcp://10.0.0.9:2376", Transport: TransportTCP}, "id")
	derived := Command(context.Background(), Config{Enabled: true, DockerHost: "tcp://10.0.0.9:2376"}, "id")
	if !reflect.DeepEqual(tcp.Args, derived.Args) {
		t.Fatalf("tcp transport argv = %v, want derived %v", tcp.Args, derived.Args)
	}
}

func TestConfigContextRoundTrip(t *testing.T) {
	if _, ok := ConfigFromContext(context.Background()); ok {
		t.Fatalf("empty context should carry no sandbox config")
	}
	cfg := Config{Enabled: true, ContainerName: "tester-harness-sandbox-7", DockerHost: "ssh://deploy@node3"}
	got, ok := ConfigFromContext(WithConfig(context.Background(), cfg))
	if !ok || !reflect.DeepEqual(got, cfg) {
		t.Fatalf("round-trip: got %+v ok=%v, want %+v ok=true", got, ok, cfg)
	}
}
