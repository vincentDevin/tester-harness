package sandbox

import (
	"context"
	"errors"
	"os/exec"
)

// Transport names how tool commands reach the sandbox.
type Transport string

const (
	TransportLocal Transport = "local"

	TransportDocker Transport = "docker"

	TransportTCP Transport = "tcp"

	TransportSSH Transport = "ssh"
)

var ErrTransportNotImplemented = errors.New("sandbox: transport not implemented")

func DeriveTransport(c Config) Transport {
	if c.Transport != "" {
		return c.Transport
	}
	if !c.Enabled {
		return TransportLocal
	}
	if c.DockerHost == "" {
		return TransportDocker
	}
	return TransportTCP
}

func errCmd(ctx context.Context, err error) *exec.Cmd {
	c := exec.CommandContext(ctx, "sandbox-transport-unimplemented")
	c.Err = err
	return c
}
