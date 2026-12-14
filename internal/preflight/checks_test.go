package preflight

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"tester-harness/internal/config"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/testkit/pgtest"
)

// selfExe is an executable that exists on every platform; checkSSH only
// resolves the binary, it never runs it.
func selfExe(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	return exe
}

func TestStatusSymbols(t *testing.T) {
	t.Parallel()
	r := Report{Checks: []Check{
		{Name: "a", Status: StatusOK},
		{Name: "b", Status: StatusWarn, Detail: "meh", Remedy: "tune it"},
		{Name: "c", Status: StatusFail},
		{Name: "d", Status: Status("bogus")},
	}}
	out := r.String()
	for _, want := range []string{"[OK  ] a", "[WARN] b", "[FAIL] c", "[????] d", "-> tune it", "1 ok, 1 warning(s), 1 failure(s)"} {
		if !strings.Contains(out, want) {
			t.Errorf("String() missing %q:\n%s", want, out)
		}
	}
	if ok, warn, fail := r.Counts(); ok+warn+fail != 3 {
		t.Errorf("unknown status must not be counted, got (%d,%d,%d)", ok, warn, fail)
	}
}

func TestLastLine(t *testing.T) {
	t.Parallel()
	tests := map[string]string{
		"":                  "",
		"single":            "single",
		"first\nsecond\n":   "second",
		"  a  \n  b  \n\n":  "b",
		"x\r\ny":            "y",
		"\n\nonly-trailing": "only-trailing",
	}
	for in, want := range tests {
		if got := lastLine([]byte(in)); got != want {
			t.Errorf("lastLine(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestResolveDSN(t *testing.T) {
	t.Setenv("DATABASE_DSN", "postgres://env@192.0.2.5:5432/db")

	cfg := &config.Config{}
	if got := resolveDSN(cfg); got != "postgres://env@192.0.2.5:5432/db" {
		t.Errorf("env fallback: resolveDSN = %q", got)
	}
	cfg.Database.DSN = "postgres://cfg@192.0.2.6:5432/db"
	if got := resolveDSN(cfg); got != "postgres://cfg@192.0.2.6:5432/db" {
		t.Errorf("config must win over env: resolveDSN = %q", got)
	}
}

func TestCheckDatabaseNoDSN(t *testing.T) {
	t.Setenv("DATABASE_DSN", "")
	c := checkDatabase(context.Background(), &config.Config{})
	if c.Status != StatusFail || !strings.HasPrefix(c.Detail, "no DSN configured") || !strings.Contains(c.Detail, "intercept rules") || !strings.Contains(c.Remedy, "DATABASE_DSN") {
		t.Fatalf("checkDatabase(no DSN) = %+v", c)
	}
}

func TestCheckDatabaseConnectFailScrubsSecret(t *testing.T) {
	t.Parallel()
	cfg := &config.Config{}
	// Invalid connect_timeout fails in DSN parsing, before any dial.
	cfg.Database.DSN = "postgres://harness:s3cret-pw@192.0.2.1:5432/x?connect_timeout=abc"
	c := checkDatabase(context.Background(), cfg)
	if c.Status != StatusFail || !strings.HasPrefix(c.Detail, "DSN set but connect failed: ") {
		t.Fatalf("checkDatabase(bad DSN) = %+v, want connect failure", c)
	}
	if strings.Contains(c.Detail, "s3cret-pw") {
		t.Errorf("Detail leaks the password: %q", c.Detail)
	}
	if !strings.Contains(c.Remedy, "start Postgres") {
		t.Errorf("Remedy = %q", c.Remedy)
	}
}

func TestCheckDatabaseReachable(t *testing.T) {
	t.Parallel()
	cfg := &config.Config{}
	cfg.Database.DSN = pgtest.Acquire(t)
	c := checkDatabase(t.Context(), cfg)
	if c.Status != StatusOK || !strings.Contains(c.Detail, "pgvector available") {
		t.Fatalf("checkDatabase(pgvector server) = %+v, want OK", c)
	}
}

// A schema earlier on search_path shadows pg_available_extensions without
// "vector", simulating a server that lacks pgvector.
func TestCheckDatabaseWithoutPgvectorWarns(t *testing.T) {
	t.Parallel()
	dsn := pgtest.Acquire(t)
	ctx := t.Context()

	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	for _, stmt := range []string{
		"CREATE SCHEMA shadow",
		"CREATE VIEW shadow.pg_available_extensions AS SELECT * FROM pg_catalog.pg_available_extensions WHERE name <> 'vector'",
	} {
		if _, err := conn.Exec(ctx, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	if err := conn.Close(ctx); err != nil {
		t.Fatal(err)
	}

	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("search_path", "shadow,pg_catalog")
	u.RawQuery = q.Encode()

	cfg := &config.Config{}
	cfg.Database.DSN = u.String()
	c := checkDatabase(ctx, cfg)
	if c.Status != StatusWarn || !strings.Contains(c.Detail, "pgvector extension is unavailable") {
		t.Fatalf("checkDatabase(no pgvector) = %+v, want WARN", c)
	}
}

func TestCheckSSH(t *testing.T) {
	t.Parallel()
	exe := selfExe(t)
	full := sandbox.Config{
		Enabled: true, Transport: sandbox.TransportSSH, SSHBin: exe,
		SSHHost: "192.0.2.20", SSHUser: "operator",
		SSHIdentityFile: "/keys/id_ed25519", SSHKnownHosts: "/keys/known_hosts",
	}
	withPort := full
	withPort.SSHPort = 2222
	missingBin := full
	missingBin.SSHBin = filepath.Join(t.TempDir(), "no-such-ssh")

	tests := []struct {
		name string
		sb   sandbox.Config
		want Check
	}{
		{"binary missing", missingBin, Check{Name: "sandbox-ssh", Status: StatusFail, Detail: "not found on PATH", Remedy: "install an ssh client"}},
		{"nothing set", sandbox.Config{Enabled: true, Transport: sandbox.TransportSSH, SSHBin: exe},
			Check{Name: "sandbox-ssh", Status: StatusFail, Detail: "missing ssh_host, ssh_user, ssh_identity_file, ssh_known_hosts", Remedy: "ssh sandbox block"}},
		{"only host set", sandbox.Config{Enabled: true, Transport: sandbox.TransportSSH, SSHBin: exe, SSHHost: "192.0.2.20"},
			Check{Name: "sandbox-ssh", Status: StatusFail, Detail: "missing ssh_user, ssh_identity_file, ssh_known_hosts"}},
		{"complete default port", full, Check{Name: "sandbox-ssh", Status: StatusOK, Detail: "operator@192.0.2.20:22 configured"}},
		{"complete custom port", withPort, Check{Name: "sandbox-ssh", Status: StatusOK, Detail: "operator@192.0.2.20:2222 configured"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			// Routed through checkSandbox to cover transport selection.
			assertChecks(t, checkSandbox(context.Background(), tt.sb), []Check{tt.want})
		})
	}
}

func TestCheckEvidenceDirFailures(t *testing.T) {
	t.Run("cannot create", func(t *testing.T) {
		blocker := filepath.Join(t.TempDir(), "blocker")
		if err := os.WriteFile(blocker, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("EVIDENCE_DIR", filepath.Join(blocker, "sub"))
		c := checkEvidenceDir()
		if c.Status != StatusWarn || !strings.HasPrefix(c.Detail, "cannot create ") || !strings.Contains(c.Remedy, "EVIDENCE_DIR") {
			t.Fatalf("checkEvidenceDir(under a file) = %+v", c)
		}
	})
	t.Run("probe not writable", func(t *testing.T) {
		dir := t.TempDir()
		// A directory at the probe path makes the write fail even as root.
		if err := os.Mkdir(filepath.Join(dir, ".preflight-probe"), 0o750); err != nil {
			t.Fatal(err)
		}
		t.Setenv("EVIDENCE_DIR", dir)
		c := checkEvidenceDir()
		if c.Status != StatusWarn || !strings.Contains(c.Detail, "is not writable") {
			t.Fatalf("checkEvidenceDir(probe blocked) = %+v", c)
		}
	})
	t.Run("default dir", func(t *testing.T) {
		wd := t.TempDir()
		t.Chdir(wd)
		t.Setenv("EVIDENCE_DIR", "")
		c := checkEvidenceDir()
		want := filepath.Join("data", "evidence")
		if c.Status != StatusOK || c.Detail != want+" writable" {
			t.Fatalf("checkEvidenceDir(default) = %+v", c)
		}
		if fi, err := os.Stat(filepath.Join(wd, want)); err != nil || !fi.IsDir() {
			t.Errorf("default evidence dir not created under cwd: %v", err)
		}
	})
}

func TestRunMissingConfigStopsEarly(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "absent.yaml")
	report := Run(context.Background(), cfgPath)

	var names []string
	for _, c := range report.Checks {
		names = append(names, c.Name)
	}
	if strings.Join(names, ",") != "runtime,privileges,config" {
		t.Fatalf("checks = %v, want runtime,privileges,config only", names)
	}
	cfgCheck := report.Checks[2]
	if cfgCheck.Status != StatusFail || !strings.Contains(cfgCheck.Detail, "cannot load "+cfgPath) || !strings.Contains(cfgCheck.Remedy, "config.example.yaml") {
		t.Errorf("config check = %+v", cfgCheck)
	}
	if report.OK() {
		t.Error("missing config must not be OK()")
	}
}

func TestRunCountsToolsAndRoutesSSH(t *testing.T) {
	t.Setenv("DATABASE_DSN", "")
	t.Setenv("EVIDENCE_DIR", t.TempDir())
	t.Setenv("HARNESS_INSTANCE_KEY_FILE", filepath.Join(t.TempDir(), "instance-key"))
	t.Setenv("HARNESS_REQUIRE_UNPRIVILEGED", "")

	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	// Single-quoted YAML keeps Windows backslashes literal.
	cfg := "" +
		"database:\n  dsn: 'postgres://harness:pw@192.0.2.1:5432/x?connect_timeout=abc'\n" +
		"security:\n  tools:\n" +
		"    - {name: scan, command: scan, enabled: true}\n" +
		"    - {name: idle, command: idle, enabled: false}\n" +
		"roles:\n  recon: {name: recon, enabled: true}\n" +
		"sandbox:\n  enabled: true\n  transport: ssh\n" +
		"  ssh_bin: '" + selfExe(t) + "'\n" +
		"  ssh_host: 192.0.2.20\n  ssh_user: operator\n" +
		"  ssh_identity_file: /keys/id\n  ssh_known_hosts: /keys/kh\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	byName := map[string]Check{}
	for _, c := range Run(context.Background(), cfgPath).Checks {
		byName[c.Name] = c
	}
	if c := byName["config"]; c.Status != StatusOK || !strings.HasSuffix(c.Detail, ": 2 tools (1 enabled), 1 roles") {
		t.Errorf("config = %+v", c)
	}
	if c := byName["database"]; c.Status != StatusFail || strings.Contains(c.Detail, ":pw@") {
		t.Errorf("database = %+v, want scrubbed connect failure", c)
	}
	if c := byName["sandbox-ssh"]; c.Status != StatusOK {
		t.Errorf("sandbox-ssh = %+v, want OK", c)
	}
	if c := byName["evidence-dir"]; c.Status != StatusOK {
		t.Errorf("evidence-dir = %+v, want OK", c)
	}
	if c := byName["instance-key"]; c.Status != StatusOK || !strings.Contains(c.Detail, "none yet") {
		t.Errorf("instance-key = %+v, want none yet", c)
	}
	if _, ok := byName["docker"]; ok {
		t.Error("ssh transport must not probe docker")
	}
}
