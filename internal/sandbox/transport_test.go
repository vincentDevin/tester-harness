package sandbox

import (
	"context"
	"errors"
	"os/exec"
	"testing"
)

// TestDeriveTransport pins the backward-compat mapping from the legacy
// Enabled+DockerHost encoding, plus the "explicit Transport wins" rule.
func TestDeriveTransport(t *testing.T) {
	cases := []struct {
		name string
		cfg  Config
		want Transport
	}{
		// zero value must stay local -- the H4 scenario harness builds the
		// executor with sandbox.Config{} and must still dispatch natively.
		{"zero value is local", Config{}, TransportLocal},
		{"disabled is local", Config{Enabled: false}, TransportLocal},
		{"enabled, no dockerhost, is docker", Config{Enabled: true}, TransportDocker},
		{"enabled, ssh:// dockerhost, is tcp (remote daemon)", Config{Enabled: true, DockerHost: "ssh://deploy@node2"}, TransportTCP},
		{"enabled, tcp:// dockerhost, is tcp (remote daemon)", Config{Enabled: true, DockerHost: "tcp://10.0.0.9:2376"}, TransportTCP},
		{"explicit ssh wins over derive", Config{Enabled: false, Transport: TransportSSH}, TransportSSH},
		{"explicit docker wins over disabled", Config{Enabled: false, Transport: TransportDocker}, TransportDocker},
		{"explicit tcp wins", Config{Enabled: true, Transport: TransportTCP}, TransportTCP},
		{"explicit local wins over enabled", Config{Enabled: true, Transport: TransportLocal}, TransportLocal},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := DeriveTransport(tc.cfg); got != tc.want {
				t.Fatalf("DeriveTransport(%+v) = %q, want %q", tc.cfg, got, tc.want)
			}
		})
	}
}

// TestSSHTransport_IncompleteConfigFailsClosed: F1 implements the ssh
// transport, but an ssh Config missing its required connection fields must still
// fail CLOSED — surfacing a clear error via Start (never panic, never silently
// run native, never dial with an ambient key/known_hosts). The zero-field ssh
// Config is exactly that case.
func TestSSHTransport_IncompleteConfigFailsClosed(t *testing.T) {
	cfg := Config{Transport: TransportSSH}
	ctx := context.Background()
	builders := map[string]*exec.Cmd{
		"Command":      Command(ctx, cfg, "id"),
		"ShellCommand": ShellCommand(ctx, cfg, "bash", "ls", ""),
	}
	for name, cmd := range builders {
		t.Run(name, func(t *testing.T) {
			if cmd == nil {
				t.Fatal("builder returned nil *exec.Cmd")
			}
			err := cmd.Start()
			if !errors.Is(err, ErrSSHConfigIncomplete) {
				t.Fatalf("Start() = %v, want ErrSSHConfigIncomplete", err)
			}
		})
	}
}

// TestUnknownTransport_Errors: an unrecognized transport value must not silently
// fall back to native — it errors on Start, same as ssh.
func TestUnknownTransport_Errors(t *testing.T) {
	cfg := Config{Transport: Transport("bogus")}
	cmd := Command(context.Background(), cfg, "id")
	err := cmd.Start()
	if !errors.Is(err, ErrTransportNotImplemented) {
		t.Fatalf("unknown transport Start() = %v, want ErrTransportNotImplemented", err)
	}
}
