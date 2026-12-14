package sandbox

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// warningDocker is a docker CLI that prints a warning to stderr on every
// call, as real ones do for deprecations and context notices.
const warningDocker = `#!/bin/sh
echo "WARNING: this CLI prints notices to stderr" >&2
case "$1" in
inspect) echo true ;;
logs) echo "gateway stdout"; echo "nft: table not loaded" >&2 ;;
rm) echo "Error: No such container: th-eng-7" >&2; exit 1 ;;
esac
`

func TestManagerParsesStdoutOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("docker stub is a POSIX shell script")
	}
	bin := filepath.Join(t.TempDir(), "docker")
	if err := os.WriteFile(bin, []byte(warningDocker), 0o755); err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(ManagerConfig{Base: Config{Enabled: true, DockerBin: bin}, Image: "sandbox:test"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	if _, ok := m.Lookup(ctx, 7); !ok {
		t.Error("a stderr warning hid a running sandbox")
	}

	out, err := m.run(ctx, "rm", "-f", "th-eng-7")
	if err == nil || !notFound(out) {
		t.Errorf("failed rm = %q, %v; docker's error text must stay visible", out, err)
	}

	logs, err := m.run(ctx, "logs", "--tail", "5", "th-eng-7-egress")
	if err != nil || !strings.Contains(string(logs), "gateway stdout") || !strings.Contains(string(logs), "table not loaded") {
		t.Errorf("logs = %q, %v; both of the container's streams are diagnostics", logs, err)
	}
}
