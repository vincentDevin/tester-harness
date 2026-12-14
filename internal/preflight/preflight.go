// Package preflight runs environment diagnostics for the harness: config,
// database, sandbox transport (docker or ssh), and the evidence directory.
// It is used by `harness --doctor` and is deliberately dependency-light and
// cross-platform (macOS, Linux, Windows) — every external dependency is probed
// rather than assumed, so a new operator gets an actionable report instead of a
// silent startup failure.
package preflight

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"tester-harness/internal/config"
	"tester-harness/internal/instancekey"
	"tester-harness/internal/sandbox"
)

// Status is the outcome of a single check.
type Status string

const (
	StatusOK   Status = "ok"
	StatusWarn Status = "warn"
	StatusFail Status = "fail"
)

// Check is one diagnostic result.
type Check struct {
	Name   string
	Status Status
	Detail string
	Remedy string
}

// Report is the full set of checks from one preflight run.
type Report struct {
	Checks []Check
}

// OK reports whether no check failed (warnings do not count as failures).
func (r Report) OK() bool {
	for _, c := range r.Checks {
		if c.Status == StatusFail {
			return false
		}
	}
	return true
}

// Counts tallies checks by status.
func (r Report) Counts() (ok, warn, fail int) {
	for _, c := range r.Checks {
		switch c.Status {
		case StatusOK:
			ok++
		case StatusWarn:
			warn++
		case StatusFail:
			fail++
		}
	}
	return ok, warn, fail
}

func (s Status) symbol() string {
	switch s {
	case StatusOK:
		return "OK  "
	case StatusWarn:
		return "WARN"
	case StatusFail:
		return "FAIL"
	default:
		return "????"
	}
}

// String renders the report as a human-readable block.
func (r Report) String() string {
	var b strings.Builder
	b.WriteString("tester-harness preflight\n")
	b.WriteString("========================\n")
	for _, c := range r.Checks {
		fmt.Fprintf(&b, "[%s] %-18s %s\n", c.Status.symbol(), c.Name, c.Detail)
		if c.Status != StatusOK && c.Remedy != "" {
			fmt.Fprintf(&b, "              -> %s\n", c.Remedy)
		}
	}
	ok, warn, fail := r.Counts()
	b.WriteString("------------------------\n")
	fmt.Fprintf(&b, "%d ok, %d warning(s), %d failure(s)\n", ok, warn, fail)
	return b.String()
}

// Run executes every check. It never returns an error: problems surface as
// individual Check entries so the caller can print the whole picture at once.
func Run(ctx context.Context, cfgPath string) Report {
	var checks []Check

	checks = append(checks, Check{
		Name:   "runtime",
		Status: StatusOK,
		Detail: fmt.Sprintf("%s/%s, %s", runtime.GOOS, runtime.GOARCH, runtime.Version()),
	})

	checks = append(checks, checkPrivileges(RequireUnprivilegedEnv()))

	cfg, err := config.Load(cfgPath)
	if err != nil {
		checks = append(checks, Check{
			Name:   "config",
			Status: StatusFail,
			Detail: fmt.Sprintf("cannot load %s: %v", cfgPath, err),
			Remedy: "copy the template: cp config.example.yaml config.yaml",
		})
		return Report{Checks: checks} // nothing else is meaningful without config
	}
	enabled := 0
	for _, t := range cfg.Security.Tools {
		if t.Enabled {
			enabled++
		}
	}
	checks = append(checks, Check{
		Name:   "config",
		Status: StatusOK,
		Detail: fmt.Sprintf("%s: %d tools (%d enabled), %d roles", cfgPath, len(cfg.Security.Tools), enabled, len(cfg.Roles)),
	})
	if len(cfg.Warnings) > 0 {
		checks = append(checks, Check{
			Name:   "config-files",
			Status: StatusWarn,
			Detail: fmt.Sprintf("%d file(s) skipped: %s", len(cfg.Warnings), strings.Join(cfg.Warnings, "; ")),
			Remedy: "fix or remove the skipped tool and role files",
		})
	}

	checks = append(checks, checkDatabase(ctx, cfg))
	checks = append(checks, checkSandbox(ctx, cfg.Sandbox)...)
	checks = append(checks, checkEngagementRequirement())
	checks = append(checks, checkOperatorSignature(ctx, countActiveOperatorKeys(cfg)))
	checks = append(checks, checkClientKey())
	checks = append(checks, checkEvidenceDir())
	checks = append(checks, checkInstanceKey(instancekey.Path()))
	checks = append(checks, checkEgress(cfg, os.Getenv)...)

	return Report{Checks: checks}
}

func resolveDSN(cfg *config.Config) string {
	if cfg.Database.DSN != "" {
		return cfg.Database.DSN
	}
	return os.Getenv("DATABASE_DSN")
}

func checkDatabase(ctx context.Context, cfg *config.Config) Check {
	dsn := resolveDSN(cfg)
	if dsn == "" {
		return Check{ //nolint:gosec // G101: a DSN read from config, not a hard-coded credential
			Name:   "database",
			Status: StatusFail,
			Detail: "no DSN configured; approvals and intercept rules are off without it",
			Remedy: "set DATABASE_DSN, e.g. postgres://harness:harness@localhost:5432/harness?sslmode=disable",
		}
	}
	connectCtx, cancel := context.WithTimeout(ctx, dbCheckTimeout)
	defer cancel()
	conn, err := pgx.Connect(connectCtx, dsn)
	if err != nil {
		return Check{
			Name:   "database",
			Status: StatusFail,
			Detail: "DSN set but connect failed: " + scrubSecrets(err.Error()),
			Remedy: "start Postgres (docker compose up -d postgres) and verify the DSN host/port/credentials",
		}
	}
	defer conn.Close(connectCtx)

	// The query gets its own budget so a slow connect cannot starve it.
	queryCtx, qcancel := context.WithTimeout(ctx, dbCheckTimeout)
	defer qcancel()
	var hasVector bool
	err = conn.QueryRow(queryCtx,
		"SELECT EXISTS (SELECT 1 FROM pg_available_extensions WHERE name = 'vector')").Scan(&hasVector)
	return vectorCheck(hasVector, err)
}

// dbCheckTimeout bounds the database check's connect and its query, each.
var dbCheckTimeout = 4 * time.Second

// vectorCheck reports a reachable database by whether pgvector is available,
// and says so when that could not be checked rather than assuming it is.
func vectorCheck(hasVector bool, err error) Check {
	switch {
	case err != nil:
		return Check{
			Name:   "database",
			Status: StatusWarn,
			Detail: "reachable, but whether pgvector is available could not be checked: " + scrubSecrets(err.Error()),
			Remedy: "check the database user can read pg_available_extensions; knowledge-base search needs the vector extension",
		}
	case !hasVector:
		return Check{
			Name:   "database",
			Status: StatusWarn,
			Detail: "reachable, but the pgvector extension is unavailable",
			Remedy: "use the pgvector/pgvector image; knowledge-base search needs the vector extension",
		}
	}
	return Check{Name: "database", Status: StatusOK, Detail: "reachable (pgvector available)"}
}

func checkSandbox(ctx context.Context, sb sandbox.Config) []Check {
	switch {
	case !sb.Enabled:
		return []Check{localSandbox(sb, "disabled")}
	case sandbox.DeriveTransport(sb) == sandbox.TransportLocal:
		// transport: local runs tools on this host as surely as a disabled
		// sandbox does, and the executor gates it the same way.
		return []Check{localSandbox(sb, "transport: local")}
	case sandbox.DeriveTransport(sb) == sandbox.TransportSSH:
		return []Check{checkSSH(sb)}
	default:
		return checkDocker(ctx, sb)
	}
}

// localSandbox reports a sandbox that runs tools on this host: allowed only
// with sandbox.allow_local or SANDBOX_ALLOW_LOCAL, and a risk even then.
func localSandbox(sb sandbox.Config, why string) Check {
	if sb.AllowLocal || envTrue(os.Getenv("SANDBOX_ALLOW_LOCAL")) {
		return Check{
			Name:   "sandbox",
			Status: StatusWarn,
			Detail: why + ", and local execution is ALLOWED: offensive tools run on this host as this user, with its config and credentials in reach",
			Remedy: "run tools in the sandbox container and remove sandbox.allow_local / SANDBOX_ALLOW_LOCAL",
		}
	}
	remedy := "run tools in the sandbox container (sandbox.enabled with the docker transport), or set sandbox.allow_local: true to run them on this host"
	if runtime.GOOS != "linux" {
		remedy = "run tools in the sandbox container: on " + runtime.GOOS + " the offensive tools run inside the Linux container, not natively"
	}
	return Check{
		Name:   "sandbox",
		Status: StatusFail,
		Detail: why + " — tools would run on the local host, which is not allowed, so every tool call will be refused",
		Remedy: remedy,
	}
}

func checkDocker(ctx context.Context, sb sandbox.Config) []Check {
	bin := sb.DockerBin
	if bin == "" {
		bin = "docker"
	}
	path, err := exec.LookPath(bin)
	if err != nil {
		return []Check{{
			Name:   "docker",
			Status: StatusFail,
			Detail: fmt.Sprintf("%q not found on PATH", bin),
			Remedy: "install Docker (Docker Desktop on macOS/Windows) so the sandbox container can run",
		}}
	}

	vctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	vArgs := dockerHostArgs(sb, "version", "--format", "{{.Server.Version}}")
	out, err := exec.CommandContext(vctx, bin, vArgs...).CombinedOutput() //nolint:gosec // G204: the docker CLI with the operator's configured host and names
	if err != nil {
		return []Check{{
			Name:   "docker",
			Status: StatusFail,
			Detail: fmt.Sprintf("found at %s but daemon unreachable: %s", path, lastLine(out)),
			Remedy: "start Docker (open Docker Desktop, or `sudo systemctl start docker`)",
		}}
	}
	checks := []Check{{Name: "docker", Status: StatusOK, Detail: "daemon " + strings.TrimSpace(string(out))}}

	name := sb.ContainerName
	if name == "" {
		name = "tester-harness-sandbox"
	}
	ictx, icancel := context.WithTimeout(ctx, 6*time.Second)
	defer icancel()
	iArgs := dockerHostArgs(sb, "inspect", "--format", "{{.State.Running}}", name)
	iout, ierr := exec.CommandContext(ictx, bin, iArgs...).CombinedOutput() //nolint:gosec // G204: the docker CLI with the operator's configured host and names
	switch {
	case ierr != nil:
		checks = append(checks, Check{
			Name:   "sandbox-container",
			Status: StatusWarn,
			Detail: fmt.Sprintf("container %q not found", name),
			Remedy: "build and start it: docker compose up -d --build sandbox",
		})
	case strings.TrimSpace(string(iout)) == "true":
		checks = append(checks, Check{Name: "sandbox-container", Status: StatusOK, Detail: fmt.Sprintf("%q running", name)})
	default:
		checks = append(checks, Check{
			Name:   "sandbox-container",
			Status: StatusWarn,
			Detail: fmt.Sprintf("container %q exists but is not running", name),
			Remedy: "start it: docker start " + name,
		})
	}
	return checks
}

func dockerHostArgs(sb sandbox.Config, sub ...string) []string {
	if sb.DockerHost == "" {
		return sub
	}
	return append([]string{"-H", sb.DockerHost}, sub...)
}

func checkSSH(sb sandbox.Config) Check {
	bin := sb.SSHBin
	if bin == "" {
		bin = "ssh"
	}
	if _, err := exec.LookPath(bin); err != nil {
		return Check{
			Name:   "sandbox-ssh",
			Status: StatusFail,
			Detail: fmt.Sprintf("%q not found on PATH", bin),
			Remedy: "install an ssh client",
		}
	}
	var missing []string
	if sb.SSHHost == "" {
		missing = append(missing, "ssh_host")
	}
	if sb.SSHUser == "" {
		missing = append(missing, "ssh_user")
	}
	if sb.SSHIdentityFile == "" {
		missing = append(missing, "ssh_identity_file")
	}
	if sb.SSHKnownHosts == "" {
		missing = append(missing, "ssh_known_hosts")
	}
	if len(missing) > 0 {
		return Check{
			Name:   "sandbox-ssh",
			Status: StatusFail,
			Detail: "incomplete ssh config: missing " + strings.Join(missing, ", "),
			Remedy: "fill in the ssh sandbox block in config",
		}
	}
	port := sb.SSHPort
	if port == 0 {
		port = 22
	}
	return Check{Name: "sandbox-ssh", Status: StatusOK, Detail: fmt.Sprintf("%s@%s:%d configured", sb.SSHUser, sb.SSHHost, port)}
}

func checkEvidenceDir() Check {
	dir := os.Getenv("EVIDENCE_DIR")
	if dir == "" {
		dir = filepath.Join("data", "evidence")
	}
	if err := os.MkdirAll(dir, 0o750); err != nil { //nolint:gosec // G703: EVIDENCE_DIR is the operator's own setting
		return Check{
			Name:   "evidence-dir",
			Status: StatusWarn,
			Detail: fmt.Sprintf("cannot create %s: %v", dir, err),
			Remedy: "set EVIDENCE_DIR to a writable path",
		}
	}
	probe := filepath.Join(dir, ".preflight-probe")
	if err := os.WriteFile(probe, []byte("ok"), 0o600); err != nil { //nolint:gosec // G703: EVIDENCE_DIR is the operator's own setting
		return Check{
			Name:   "evidence-dir",
			Status: StatusWarn,
			Detail: fmt.Sprintf("%s is not writable: %v", dir, err),
			Remedy: "set EVIDENCE_DIR to a writable path",
		}
	}
	_ = os.Remove(probe) //nolint:gosec // G703: EVIDENCE_DIR is the operator's own setting
	return Check{Name: "evidence-dir", Status: StatusOK, Detail: dir + " writable"}
}

func lastLine(b []byte) string {
	s := strings.TrimSpace(string(b))
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		s = strings.TrimSpace(s[i+1:])
	}
	return s
}

var (
	reDSNUserPass = regexp.MustCompile(`(//[^:/@\s]+:)[^@\s]+(@)`)
	rePasswordKV  = regexp.MustCompile(`(?i)(password=)\S+`)
)

// scrubSecrets removes credential material that might appear in a DSN or error.
func scrubSecrets(s string) string {
	s = reDSNUserPass.ReplaceAllString(s, "$1***$2")
	s = rePasswordKV.ReplaceAllString(s, "${1}***")
	return s
}

// envTrue reads a boolean environment value.
func envTrue(raw string) bool {
	b, err := strconv.ParseBool(strings.TrimSpace(raw))
	return err == nil && b
}
