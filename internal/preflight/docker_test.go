package preflight

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"tester-harness/internal/sandbox"
)

// fakeDocker writes a POSIX sh stand-in for the docker CLI into dir. It logs
// each argv to argLog, drops a leading "-H <host>", and runs the given shell
// bodies for "version" and "inspect". Tests that exec it stay sequential so a
// concurrent fork cannot hold the script's write fd (ETXTBSY).
func fakeDocker(t *testing.T, dir, version, inspect string) (bin, argLog string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("docker stub is a POSIX shell script")
	}
	argLog = filepath.Join(dir, "args.log")
	script := "#!/bin/sh\n" +
		"printf '%s\\n' \"$*\" >> '" + argLog + "'\n" +
		"if [ \"$1\" = -H ]; then shift 2; fi\n" +
		"case \"$1\" in\n" +
		"version) " + version + " ;;\n" +
		"inspect) " + inspect + " ;;\n" +
		"*) exit 64 ;;\n" +
		"esac\n"
	bin = filepath.Join(dir, "docker")
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, argLog
}

func readArgLog(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read arg log: %v", err)
	}
	return string(b)
}

const (
	versionOK   = "echo 27.3.1"
	versionDown = "echo 'Cannot connect to the Docker daemon' >&2; echo 'Is the docker daemon running?' >&2; exit 1"
	inspectGone = "echo 'Error: No such object' >&2; exit 1"
)

func TestCheckDockerWithStub(t *testing.T) {
	tests := []struct {
		name       string
		version    string
		inspect    string
		sb         sandbox.Config
		want       []Check // Name+Status, plus Detail/Remedy substrings when set
		wantArgLog []string
	}{
		{
			name:    "daemon unreachable",
			version: versionDown,
			sb:      sandbox.Config{Enabled: true},
			want: []Check{{
				Name: "docker", Status: StatusFail,
				Detail: "daemon unreachable: Is the docker daemon running?", Remedy: "start Docker",
			}},
			wantArgLog: []string{"version --format {{.Server.Version}}"},
		},
		{
			name:    "container running",
			version: versionOK,
			inspect: "echo true",
			sb:      sandbox.Config{Enabled: true, ContainerName: "harness-sbx"},
			want: []Check{
				{Name: "docker", Status: StatusOK, Detail: "daemon 27.3.1"},
				{Name: "sandbox-container", Status: StatusOK, Detail: `"harness-sbx" running`},
			},
			wantArgLog: []string{"inspect --format {{.State.Running}} harness-sbx"},
		},
		{
			name:    "container stopped",
			version: versionOK,
			inspect: "echo false",
			sb:      sandbox.Config{Enabled: true, ContainerName: "harness-sbx"},
			want: []Check{
				{Name: "docker", Status: StatusOK},
				{Name: "sandbox-container", Status: StatusWarn, Detail: "exists but is not running", Remedy: "docker start harness-sbx"},
			},
		},
		{
			name:    "container missing uses default name",
			version: versionOK,
			inspect: inspectGone,
			sb:      sandbox.Config{Enabled: true, Transport: sandbox.TransportDocker},
			want: []Check{
				{Name: "docker", Status: StatusOK},
				{Name: "sandbox-container", Status: StatusWarn, Detail: `"tester-harness-sandbox" not found`, Remedy: "docker compose up"},
			},
			wantArgLog: []string{"inspect --format {{.State.Running}} tester-harness-sandbox"},
		},
		{
			name:    "remote daemon gets -H",
			version: versionOK,
			inspect: "echo true",
			sb:      sandbox.Config{Enabled: true, DockerHost: "tcp://192.0.2.10:2375", ContainerName: "sbx"},
			want: []Check{
				{Name: "docker", Status: StatusOK},
				{Name: "sandbox-container", Status: StatusOK},
			},
			wantArgLog: []string{
				"-H tcp://192.0.2.10:2375 version --format {{.Server.Version}}",
				"-H tcp://192.0.2.10:2375 inspect --format {{.State.Running}} sbx",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bin, argLog := fakeDocker(t, t.TempDir(), tt.version, tt.inspect)
			sb := tt.sb
			sb.DockerBin = bin

			got := checkSandbox(context.Background(), sb)
			assertChecks(t, got, tt.want)

			log := readArgLog(t, argLog)
			for _, line := range tt.wantArgLog {
				if !strings.Contains(log, line+"\n") {
					t.Errorf("arg log missing %q:\n%s", line, log)
				}
			}
		})
	}
}

func TestCheckDockerDefaultBinFromPATH(t *testing.T) {
	dir := t.TempDir()
	_, argLog := fakeDocker(t, dir, versionOK, "echo true")
	t.Setenv("PATH", dir)

	got := checkDocker(context.Background(), sandbox.Config{Enabled: true})
	assertChecks(t, got, []Check{
		{Name: "docker", Status: StatusOK, Detail: "daemon 27.3.1"},
		{Name: "sandbox-container", Status: StatusOK, Detail: `"tester-harness-sandbox" running`},
	})
	if log := readArgLog(t, argLog); !strings.Contains(log, "version") {
		t.Errorf("stub on PATH was not invoked:\n%s", log)
	}
}

func TestCheckDockerBinMissing(t *testing.T) {
	t.Parallel()
	bin := filepath.Join(t.TempDir(), "no-such-docker")
	got := checkDocker(context.Background(), sandbox.Config{Enabled: true, DockerBin: bin})
	assertChecks(t, got, []Check{{Name: "docker", Status: StatusFail, Detail: "not found on PATH", Remedy: "install Docker"}})
}

func TestDockerHostArgs(t *testing.T) {
	t.Parallel()
	if got := strings.Join(dockerHostArgs(sandbox.Config{}, "ps", "-a"), " "); got != "ps -a" {
		t.Errorf("no host: %q, want %q", got, "ps -a")
	}
	got := strings.Join(dockerHostArgs(sandbox.Config{DockerHost: "ssh://198.51.100.7"}, "ps"), " ")
	if got != "-H ssh://198.51.100.7 ps" {
		t.Errorf("with host: %q, want %q", got, "-H ssh://198.51.100.7 ps")
	}
}

// assertChecks compares Name and Status exactly; Detail and Remedy in want are
// substrings and are skipped when empty.
func assertChecks(t *testing.T, got, want []Check) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %d checks %+v, want %d", len(got), got, len(want))
	}
	for i, w := range want {
		g := got[i]
		if g.Name != w.Name || g.Status != w.Status {
			t.Errorf("check[%d] = %s/%s (%s), want %s/%s", i, g.Name, g.Status, g.Detail, w.Name, w.Status)
		}
		if w.Detail != "" && !strings.Contains(g.Detail, w.Detail) {
			t.Errorf("check[%d] Detail = %q, want it to contain %q", i, g.Detail, w.Detail)
		}
		if w.Remedy != "" && !strings.Contains(g.Remedy, w.Remedy) {
			t.Errorf("check[%d] Remedy = %q, want it to contain %q", i, g.Remedy, w.Remedy)
		}
	}
}
