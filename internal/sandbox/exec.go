// Package sandbox executes tool commands away from the host and constrains what
// they may touch. Command and ShellCommand build an *exec.Cmd that runs a tool
// over the configured transport (local, Docker exec, Docker-over-TCP, or SSH),
// while Scope and its policy types enforce an engagement's rules of engagement —
// target allow/deny matching, time windows, rate limits, per-tool approval and
// dry-run — against each command's argv. Manager handles sandbox container
// lifecycle, Scheduler spreads sandboxes across hosts, and Binding ties an
// active Scope to a conversation.
package sandbox

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
)

// Config is the sandbox transport and tool environment configuration.
type Config struct {
	Enabled       bool   `yaml:"enabled" json:"enabled"`
	ContainerName string `yaml:"container_name,omitempty" json:"container_name,omitempty"`
	DockerBin     string `yaml:"docker_bin,omitempty" json:"docker_bin,omitempty"`

	DockerHost string `yaml:"docker_host,omitempty" json:"docker_host,omitempty"`

	Transport Transport `yaml:"transport,omitempty" json:"transport,omitempty"`

	Zone string `yaml:"zone,omitempty" json:"zone,omitempty"`

	// Env carries per-call environment variables (K=V) for the tool process,
	// e.g. the per-vantage opsec profile handed to native probes.
	Env []string `yaml:"env,omitempty" json:"env,omitempty"`

	// OS is the operating system of the box, "linux" | "windows" | "darwin".
	// Empty means linux (the default sandbox image). It gates which
	// persistence/beacon techniques may be planted here: a technique for one OS
	// is refused on a box of another.
	OS string `yaml:"os,omitempty" json:"os,omitempty"`

	Scope *Scope `yaml:"scope,omitempty" json:"scope,omitempty"`

	SSHHost string `yaml:"ssh_host,omitempty" json:"ssh_host,omitempty"`

	SSHUser string `yaml:"ssh_user,omitempty" json:"ssh_user,omitempty"`

	SSHPort int `yaml:"ssh_port,omitempty" json:"ssh_port,omitempty"`

	SSHBin string `yaml:"ssh_bin,omitempty" json:"ssh_bin,omitempty"`

	SSHIdentityFile string `yaml:"ssh_identity_file,omitempty" json:"ssh_identity_file,omitempty"`

	SSHKnownHosts string `yaml:"ssh_known_hosts,omitempty" json:"ssh_known_hosts,omitempty"`

	SSHStrictHostKeyChecking string `yaml:"ssh_strict_host_key_checking,omitempty" json:"ssh_strict_host_key_checking,omitempty"`

	SSHCredentialName string `yaml:"ssh_credential_name,omitempty" json:"ssh_credential_name,omitempty"`

	// AllowLocal permits the local transport (sandbox disabled): tools then run
	// on the harness host as the harness user. Off unless set explicitly.
	AllowLocal bool `yaml:"allow_local,omitempty" json:"allow_local,omitempty"`
}

const (
	defaultContainerName = "tester-harness-sandbox"
	defaultDockerBin     = "docker"
	defaultSSHBin        = "ssh"
	defaultSSHPort       = 22
)

func (c Config) withDefaults() Config {
	if c.ContainerName == "" {
		c.ContainerName = defaultContainerName
	}
	if c.DockerBin == "" {
		c.DockerBin = defaultDockerBin
	}
	return c
}

func (c Config) dockerArgs(sub ...string) []string {
	if c.DockerHost == "" {
		return sub
	}
	return append([]string{"-H", c.DockerHost}, sub...)
}

// ErrSSHConfigIncomplete reports missing SSH transport fields.
var ErrSSHConfigIncomplete = errors.New("sandbox: ssh transport config incomplete")

func (c Config) withSSHDefaults() Config {
	if c.SSHBin == "" {
		c.SSHBin = defaultSSHBin
	}
	if c.SSHPort == 0 {
		c.SSHPort = defaultSSHPort
	}
	return c
}

func (c Config) validateSSH() error {
	var missing []string
	if c.SSHHost == "" {
		missing = append(missing, "ssh_host")
	}
	if c.SSHUser == "" {
		missing = append(missing, "ssh_user")
	}
	if c.SSHKnownHosts == "" {
		missing = append(missing, "ssh_known_hosts")
	}
	if c.SSHIdentityFile == "" {
		missing = append(missing, "ssh_identity_file")
	}
	if len(missing) > 0 {
		return fmt.Errorf("%w: missing %s", ErrSSHConfigIncomplete, strings.Join(missing, ", "))
	}
	return nil
}

func (c Config) strictHostKeyMode() string {
	if strings.EqualFold(strings.TrimSpace(c.SSHStrictHostKeyChecking), "accept-new") {
		return "accept-new"
	}
	return "yes"
}

func (c Config) sshArgs(tty bool, remote ...string) []string {
	a := make([]string, 0, len(remote)+16)
	if tty {
		a = append(a, "-tt")
	}
	a = append(a,

		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking="+c.strictHostKeyMode(),
		"-o", "UserKnownHostsFile="+c.SSHKnownHosts,

		"-o", "IdentitiesOnly=yes",
		"-i", c.SSHIdentityFile,
		"-p", strconv.Itoa(c.SSHPort),
		c.SSHUser+"@"+c.SSHHost,
		"--",
	)
	return append(a, remote...)
}

var safeShellToken = regexp.MustCompile(`^[A-Za-z0-9_@%+=:,./-]+$`)

func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	if safeShellToken.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func shellQuoteAll(tokens []string) []string {
	out := make([]string, len(tokens))
	for i, t := range tokens {
		out[i] = shellQuote(t)
	}
	return out
}

// ShellExecFlag returns the flag an interpreter uses to run a command string:
// cmd.exe uses /C, PowerShell uses -Command, and POSIX shells (sh, bash, …)
// use -c. The interpreter may be a bare name or a path, with or without a
// .exe suffix.
func ShellExecFlag(shell string) string {
	s := strings.ToLower(strings.TrimSpace(shell))
	if i := strings.LastIndexAny(s, `/\`); i >= 0 {
		s = s[i+1:]
	}
	s = strings.TrimSuffix(s, ".exe")
	switch s {
	case "cmd":
		return "/C"
	case "powershell", "pwsh":
		return "-Command"
	default:
		return "-c"
	}
}

func sshShellTokens(shell, commandLine, workDir string) []string {
	inner := commandLine
	if workDir != "" {
		inner = "cd " + shellQuote(workDir) + " && " + commandLine
	}
	return []string{shell, ShellExecFlag(shell), shellQuote(inner)}
}

// Command builds an *exec.Cmd that runs name with args over the configured transport.
func Command(ctx context.Context, cfg Config, name string, args ...string) *exec.Cmd {
	switch t := DeriveTransport(cfg); t {
	case TransportLocal:
		cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // G204: the sandbox transport runs tool commands by design, after the scope and approval gates
		if len(cfg.Env) > 0 {
			cmd.Env = append(os.Environ(), cfg.Env...)
		}
		return cmd
	case TransportDocker, TransportTCP:
		cfg = cfg.withDefaults()
		full := make([]string, 0, len(args)+3+2*len(cfg.Env))
		full = append(full, "exec", "--interactive=false")
		for _, kv := range cfg.Env {
			full = append(full, "-e", kv)
		}
		full = append(full, cfg.ContainerName, name)
		full = append(full, args...)
		return exec.CommandContext(ctx, cfg.DockerBin, cfg.dockerArgs(full...)...) //nolint:gosec // G204: the sandbox transport runs tool commands by design, after the scope and approval gates
	case TransportSSH:
		cfg = cfg.withSSHDefaults()
		if err := cfg.validateSSH(); err != nil {
			return errCmd(ctx, err)
		}
		remote := make([]string, 0, len(args)+len(cfg.Env)+2)
		if len(cfg.Env) > 0 {
			remote = append(remote, "env")
			for _, kv := range cfg.Env {
				remote = append(remote, shellQuote(kv))
			}
		}
		remote = append(remote, shellQuoteAll(append([]string{name}, args...))...)
		return exec.CommandContext(ctx, cfg.SSHBin, cfg.sshArgs(false, remote...)...) //nolint:gosec // G204: the sandbox transport runs tool commands by design, after the scope and approval gates
	default:
		return errCmd(ctx, fmt.Errorf("%w: %q", ErrTransportNotImplemented, t))
	}
}

// ShellCommand builds an *exec.Cmd that runs commandLine through shell over the configured transport.
func ShellCommand(ctx context.Context, cfg Config, shell, commandLine, workDir string) *exec.Cmd {
	switch t := DeriveTransport(cfg); t {
	case TransportLocal:
		cmd := exec.CommandContext(ctx, shell, ShellExecFlag(shell), commandLine) //nolint:gosec // G204: the sandbox transport runs tool commands by design, after the scope and approval gates
		if workDir != "" {
			cmd.Dir = workDir
		}
		if len(cfg.Env) > 0 {
			cmd.Env = append(os.Environ(), cfg.Env...)
		}
		return cmd
	case TransportDocker, TransportTCP:
		cfg = cfg.withDefaults()
		full := []string{"exec", "--interactive=false"}
		if workDir != "" {
			full = append(full, "-w", workDir)
		}
		for _, kv := range cfg.Env {
			full = append(full, "-e", kv)
		}
		full = append(full, cfg.ContainerName, shell, ShellExecFlag(shell), commandLine)
		return exec.CommandContext(ctx, cfg.DockerBin, cfg.dockerArgs(full...)...) //nolint:gosec // G204: the sandbox transport runs tool commands by design, after the scope and approval gates
	case TransportSSH:
		cfg = cfg.withSSHDefaults()
		if err := cfg.validateSSH(); err != nil {
			return errCmd(ctx, err)
		}
		remote := append([]string{}, sshShellTokens(shell, commandLine, workDir)...)
		if len(cfg.Env) > 0 {
			prefixed := []string{"env"}
			for _, kv := range cfg.Env {
				prefixed = append(prefixed, shellQuote(kv))
			}
			remote = append(prefixed, remote...)
		}
		return exec.CommandContext(ctx, cfg.SSHBin, cfg.sshArgs(false, remote...)...) //nolint:gosec // G204: the sandbox transport runs tool commands by design, after the scope and approval gates
	default:
		return errCmd(ctx, fmt.Errorf("%w: %q", ErrTransportNotImplemented, t))
	}
}
