package main

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
)

// probeBinaries are the client-side tools that can run on a target-facing box.
// They are one-shot probes or long-running helpers; the CLI starts/stops the
// long-running ones and bundles all of them for a remote host.
var probeBinaries = []string{
	"capture-proxy",
	"grpc-probe",
	"h2-probe",
	"screenshot-probe",
	"harness-verify",
}

type probeState struct {
	Name    string   `json:"name"`
	PID     int      `json:"pid"`
	Args    []string `json:"args"`
	Started string   `json:"started"`
	Log     string   `json:"log"`
	Binary  string   `json:"binary"`
}

func probeDir() string {
	if d := strings.TrimSpace(os.Getenv("HARNESS_PROBE_DIR")); d != "" {
		return d
	}
	if d := os.Getenv("XDG_STATE_HOME"); d != "" {
		return filepath.Join(d, "tester-harness", "probes")
	}
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, ".local", "state", "tester-harness", "probes")
	}
	return filepath.Join(os.TempDir(), "tester-harness-probes")
}

func (a *app) probeBinary(name string) string {
	for _, p := range []string{
		filepath.Join(a.root, "bin", name),
		filepath.Join(a.root, name),
	} {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return ""
}

func (a *app) probeBuildOne(name string) (string, error) {
	if !isProbe(name) {
		return "", fmt.Errorf("%q is not a probe binary", name)
	}
	out := filepath.Join(a.root, "bin", name)
	if err := os.MkdirAll(filepath.Dir(out), 0o750); err != nil {
		return "", err
	}
	cmd := exec.Command("go", "build", "-o", out, "./cmd/"+name) //nolint:gosec // G204: the operator picks the probe name
	cmd.Dir = a.root
	if b, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("build %s: %w: %s", name, err, strings.TrimSpace(string(b)))
	}
	return out, nil
}

func isProbe(name string) bool {
	for _, p := range probeBinaries {
		if p == name {
			return true
		}
	}
	return false
}

func (a *app) cmdProbe(rest []string) int {
	if len(rest) == 0 {
		return a.menuProbes()
	}
	sub, args := rest[0], rest[1:]
	switch sub {
	case "list", "status":
		a.probeList()
		return 0
	case "start":
		fs := a.flags("probe start")
		build := fs.Bool("build", true, "build the binary first if it is missing")
		if !a.parse(fs, rest[1:]) || fs.NArg() == 0 {
			a.ui.fail("usage: probe start <name> [args…]")
			return 2
		}
		name := fs.Arg(0)
		if err := a.probeStart(name, fs.Args()[1:], *build); err != nil {
			a.ui.fail("%v", err)
			return 1
		}
		return 0
	case "stop":
		fs := a.flags("probe stop")
		if !a.parse(fs, args) || fs.NArg() == 0 {
			a.ui.fail("usage: probe stop <name>")
			return 2
		}
		if err := a.probeStop(fs.Arg(0)); err != nil {
			a.ui.fail("%v", err)
			return 1
		}
		return 0
	case "restart":
		fs := a.flags("probe restart")
		if !a.parse(fs, args) || fs.NArg() == 0 {
			a.ui.fail("usage: probe restart <name> [args…]")
			return 2
		}
		name := fs.Arg(0)
		_ = a.probeStop(name)
		if err := a.probeStart(name, fs.Args()[1:], true); err != nil {
			a.ui.fail("%v", err)
			return 1
		}
		return 0
	case "logs":
		fs := a.flags("probe logs")
		tail := fs.Int("tail", 40, "lines to show")
		if !a.parse(fs, args) || fs.NArg() == 0 {
			a.ui.fail("usage: probe logs <name> [--tail N]")
			return 2
		}
		a.probeLogs(fs.Arg(0), *tail)
		return 0
	case "run":
		fs := a.flags("probe run")
		if !a.parse(fs, args) || fs.NArg() == 0 {
			a.ui.fail("usage: probe run <name> [args…]")
			return 2
		}
		if err := a.probeRun(fs.Arg(0), fs.Args()[1:]); err != nil {
			a.ui.fail("%v", err)
			return 1
		}
		return 0
	case "build":
		fs := a.flags("probe build")
		all := fs.Bool("all", true, "build every probe")
		if !a.parse(fs, args) {
			return 2
		}
		names := probeBinaries
		if !*all && fs.NArg() > 0 {
			names = fs.Args()
		}
		return a.probeBuild(names)
	case "bundle":
		fs := a.flags("probe bundle")
		goos := fs.String("os", runtime.GOOS, "target GOOS")
		goarch := fs.String("arch", runtime.GOARCH, "target GOARCH")
		out := fs.String("out", "", "output tarball (default probes-<os>-<arch>.tar.gz)")
		if !a.parse(fs, args) {
			return 2
		}
		if err := a.probeBundle(*goos, *goarch, *out); err != nil {
			a.ui.fail("%v", err)
			return 1
		}
		return 0
	default:
		a.ui.fail("unknown probe subcommand %q (list|start|stop|restart|logs|run|build|bundle)", sub)
		return 2
	}
}

func (a *app) probeList() {
	rows := [][]string{}
	seen := map[string]bool{}
	for _, name := range probeBinaries {
		seen[name] = true
		bin := a.probeBinary(name)
		built := "missing"
		if bin != "" {
			built = "built"
		}
		state, running := a.probeRunning(name)
		status, pid, started := "stopped", "", ""
		if running {
			status, pid, started = "running", fmt.Sprint(state.PID), state.Started
		}
		rows = append(rows, []string{name, built, status, pid, started})
	}
	// State files for binaries that are no longer in the known set.
	for _, st := range a.allProbeStates() {
		if seen[st.Name] {
			continue
		}
		_, running := a.probeRunning(st.Name)
		status := "stopped"
		if running {
			status = "running"
		}
		rows = append(rows, []string{st.Name, "built", status, fmt.Sprint(st.PID), st.Started})
	}
	a.ui.table([]string{"probe", "binary", "state", "pid", "started"}, rows)
	a.ui.note("state and logs: %s", probeDir())
}

func (a *app) probeRunning(name string) (probeState, bool) {
	state, err := a.readProbeState(name)
	if err != nil {
		return probeState{}, false
	}
	if !processAlive(state.PID) {
		return state, false
	}
	return state, true
}

func (a *app) readProbeState(name string) (probeState, error) {
	raw, err := os.ReadFile(filepath.Join(probeDir(), name+".json"))
	if err != nil {
		return probeState{}, err
	}
	var st probeState
	if err := json.Unmarshal(raw, &st); err != nil {
		return probeState{}, err
	}
	return st, nil
}

func (a *app) writeProbeState(st probeState) error {
	if err := os.MkdirAll(probeDir(), 0o700); err != nil {
		return err
	}
	raw, _ := json.MarshalIndent(st, "", "  ")
	return os.WriteFile(filepath.Join(probeDir(), st.Name+".json"), append(raw, '\n'), 0o600)
}

func (a *app) allProbeStates() []probeState {
	entries, err := os.ReadDir(probeDir())
	if err != nil {
		return nil
	}
	var out []probeState
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		if st, err := a.readProbeState(strings.TrimSuffix(e.Name(), ".json")); err == nil {
			out = append(out, st)
		}
	}
	return out
}

func (a *app) probeStart(name string, args []string, build bool) error {
	if _, running := a.probeRunning(name); running {
		return fmt.Errorf("%s is already running", name)
	}
	bin := a.probeBinary(name)
	if bin == "" && build {
		var err error
		if bin, err = a.probeBuildOne(name); err != nil {
			return err
		}
	}
	if bin == "" {
		return fmt.Errorf("no %s binary under bin/ or the repository root; run `harness-cli probe build`", name)
	}
	if err := os.MkdirAll(probeDir(), 0o700); err != nil {
		return err
	}
	logPath := filepath.Join(probeDir(), name+".log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = logFile.Close() }()

	cmd := exec.Command(bin, args...) //nolint:gosec // G204: bin is one of the fixed probe binaries
	cmd.Dir = a.root
	cmd.Env = a.envWithDotEnv()
	cmd.Stdout, cmd.Stderr = logFile, logFile
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start %s: %w", name, err)
	}
	pid := cmd.Process.Pid
	st := probeState{
		Name: name, PID: pid, Args: args,
		Started: time.Now().Format(time.RFC3339), Log: logPath, Binary: bin,
	}
	if err := a.writeProbeState(st); err != nil {
		_ = cmd.Process.Kill()
		return err
	}
	// Reap the child if it exits while we are still attached (for example a
	// typo in its flags); a probe that survives is left running when we exit.
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	select {
	case err := <-exited:
		_ = os.Remove(filepath.Join(probeDir(), name+".json"))
		a.ui.fail("%s exited immediately (%v); last log lines:", name, err)
		a.probeLogs(name, 10)
		return fmt.Errorf("%s did not stay running", name)
	case <-time.After(300 * time.Millisecond):
	}
	a.ui.ok("%s started (pid %d)", name, pid)
	a.ui.note("log: %s", logPath)
	return nil
}

func (a *app) probeStop(name string) error {
	state, running := a.probeRunning(name)
	if !running {
		_ = os.Remove(filepath.Join(probeDir(), name+".json"))
		a.ui.note("%s is not running", name)
		return nil
	}
	proc, err := os.FindProcess(state.PID)
	if err != nil {
		return err
	}
	_ = terminate(proc)
	for i := 0; i < 50; i++ {
		if !processAlive(state.PID) {
			_ = os.Remove(filepath.Join(probeDir(), name+".json"))
			a.ui.ok("%s stopped", name)
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	_ = proc.Kill()
	_ = os.Remove(filepath.Join(probeDir(), name+".json"))
	a.ui.warn("%s did not stop cleanly; killed it", name)
	return nil
}

func (a *app) probeLogs(name string, tail int) {
	path := filepath.Join(probeDir(), name+".log")
	raw, err := os.ReadFile(path)
	if err != nil {
		a.ui.fail("no log for %s (%s)", name, path)
		return
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	if tail > 0 && len(lines) > tail {
		lines = lines[len(lines)-tail:]
	}
	for _, l := range lines {
		a.ui.line(l)
	}
}

func (a *app) probeRun(name string, args []string) error {
	bin := a.probeBinary(name)
	if bin == "" {
		bin, _ = a.probeBuildOne(name)
	}
	if bin == "" {
		return fmt.Errorf("no %s binary; run `harness-cli probe build`", name)
	}
	cmd := exec.Command(bin, args...) //nolint:gosec // G204: bin is one of the fixed probe binaries
	cmd.Dir = a.root
	cmd.Env = a.envWithDotEnv()
	cmd.Stdout, cmd.Stderr, cmd.Stdin = os.Stdout, os.Stderr, os.Stdin
	return cmd.Run()
}

func (a *app) probeBuild(names []string) int {
	failed := 0
	for _, name := range names {
		if _, err := a.probeBuildOne(name); err != nil {
			a.ui.fail("%v", err)
			failed++
			continue
		}
		a.ui.ok("built bin/%s", name)
	}
	if failed > 0 {
		return 1
	}
	return 0
}

// probeBundle cross-compiles the probes into a tarball a remote box can unpack
// and run, with a manifest of the exact version and examples.
func (a *app) probeBundle(goos, goarch, out string) error {
	if out == "" {
		out = fmt.Sprintf("probes-%s-%s.tar.gz", goos, goarch)
	}
	tmp, err := os.MkdirTemp("", "harness-probe-bundle-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmp) }()

	suffix := ""
	if goos == "windows" {
		suffix = ".exe"
	}
	var built []string
	for _, name := range probeBinaries {
		dest := filepath.Join(tmp, name+suffix)
		cmd := exec.Command("go", "build", "-trimpath", "-o", dest, "./cmd/"+name) //nolint:gosec // G204: the operator picks the probe name
		cmd.Dir = a.root
		cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0")
		if b, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("build %s for %s/%s: %w: %s", name, goos, goarch, err, strings.TrimSpace(string(b)))
		}
		built = append(built, name+suffix)
	}
	manifest := fmt.Sprintf(`tester-harness probe bundle
version: %s
target:  %s/%s
built:   %s

These are client-side probes. Copy them to the target-facing box and run them
there; they talk to the target, not to the harness.

Examples:
  capture-proxy serve -listen :3128 -ca ca.pem          # long-running HTTP capture
  grpc-probe host:443 pkg.Service/Method               # one-shot gRPC call
  h2-probe host:443                                    # HTTP/2 probe
  screenshot-probe -url https://host/ -out page.png    # headless capture
  harness-verify bundle.tar                            # verify an audit bundle
`, version, goos, goarch, time.Now().UTC().Format(time.RFC3339))
	if err := os.WriteFile(filepath.Join(tmp, "MANIFEST.txt"), []byte(manifest), 0o600); err != nil {
		return err
	}
	built = append(built, "MANIFEST.txt")

	f, err := os.Create(out)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for _, name := range built {
		if err := addToTar(tw, filepath.Join(tmp, name), name); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}
	info, _ := os.Stat(out)
	a.ui.ok("bundle %s (%d files, %d bytes)", out, len(built), sizeOf(info))
	a.ui.note("unpack on the remote box: tar xzf %s", filepath.Base(out))
	return nil
}

func addToTar(tw *tar.Writer, path, name string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	hdr, err := tar.FileInfoHeader(info, "")
	if err != nil {
		return err
	}
	hdr.Name = name
	hdr.Mode = 0o755
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	_, err = io.Copy(tw, f)
	return err
}

func sizeOf(info os.FileInfo) int64 {
	if info == nil {
		return 0
	}
	return info.Size()
}

// --- menu ------------------------------------------------------------------

func (a *app) menuProbes() int {
	for {
		choice := a.ui.pick("Probes & clients", []string{
			"List probes and state",
			"Start a probe",
			"Stop a running probe",
			"Show a probe's log",
			"Run a probe in the foreground",
			"Build all probe binaries",
			"Bundle probes for a remote host",
		})
		switch choice {
		case -1:
			return 0
		case 0:
			a.probeList()
		case 1:
			labels := slices.Clone(probeBinaries)
			idx := a.ui.pick("Which probe?", labels)
			if idx < 0 {
				continue
			}
			args := a.ui.ask("arguments (blank for none)", "")
			if err := a.probeStart(probeBinaries[idx], strings.Fields(args), true); err != nil {
				a.ui.fail("%v", err)
			}
		case 2:
			var running []string
			for _, p := range probeBinaries {
				if _, ok := a.probeRunning(p); ok {
					running = append(running, p)
				}
			}
			if len(running) == 0 {
				a.ui.note("nothing is running")
				continue
			}
			idx := a.ui.pick("Stop which probe?", running)
			if idx < 0 {
				continue
			}
			if err := a.probeStop(running[idx]); err != nil {
				a.ui.fail("%v", err)
			}
		case 3:
			idx := a.ui.pick("Log for which probe?", probeBinaries)
			if idx >= 0 {
				a.probeLogs(probeBinaries[idx], 40)
			}
		case 4:
			idx := a.ui.pick("Run which probe?", probeBinaries)
			if idx < 0 {
				continue
			}
			args := a.ui.ask("arguments", "")
			if err := a.probeRun(probeBinaries[idx], strings.Fields(args)); err != nil {
				a.ui.fail("%v", err)
			}
		case 5:
			a.probeBuild(probeBinaries)
		case 6:
			goos := a.ui.ask("target OS (linux/darwin/windows)", runtime.GOOS)
			goarch := a.ui.ask("target arch (amd64/arm64)", runtime.GOARCH)
			if err := a.probeBundle(goos, goarch, ""); err != nil {
				a.ui.fail("%v", err)
			}
		}
	}
}
