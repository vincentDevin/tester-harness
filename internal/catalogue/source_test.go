package catalogue

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"tester-harness/internal/sandbox"
)

// fakeDocker writes an executable that stands in for the container CLI. The
// script receives: exec --interactive=false <container> <cmd> [args...].
func fakeDocker(t *testing.T, body string) sandbox.Config {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell stub requires a POSIX shell")
	}
	bin := filepath.Join(t.TempDir(), "docker")
	script := "#!/bin/sh\ncmd=$4\n" + body
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return sandbox.Config{Enabled: true, ContainerName: "c", DockerBin: bin}
}

const sampleDoc = `{"exploit_a":{"type":"exploit","fullname":"exploit/linux/http/zeta_rce","references":["CVE-2021-0001"]}}`

func TestSandboxSourceLoad(t *testing.T) {
	cfg := fakeDocker(t, `case "$cmd" in
cat) printf '%s' '`+sampleDoc+`';;
dpkg-query) printf ' 6.4.1-0kali1 \n';;
esac
`)
	entries, version, err := NewSandboxSource(cfg).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(version, "6.4.1-0kali1@sha256:") || len(version) != len("6.4.1-0kali1@sha256:")+12 {
		t.Errorf("version = %q", version)
	}
	if len(entries) != 1 || entries[0].Module != "exploit/linux/http/zeta_rce" || entries[0].CatalogueVersion != version {
		t.Errorf("entries = %+v", entries)
	}
}

func TestSandboxSourceVersionFallback(t *testing.T) {
	for name, dpkg := range map[string]string{
		"dpkg fails":       "echo no such package >&2; exit 1",
		"empty version":    "printf ''",
		"multiword output": "printf 'a b'",
	} {
		t.Run(name, func(t *testing.T) {
			cfg := fakeDocker(t, `case "$cmd" in
cat) printf '%s' '`+sampleDoc+`';;
dpkg-query) `+dpkg+`;;
esac
`)
			_, version, err := NewSandboxSource(cfg).Load(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(version, "sha256:") {
				t.Errorf("version = %q, want digest only", version)
			}
		})
	}
}

func TestSandboxSourceLoadErrors(t *testing.T) {
	tests := []struct {
		name, script, want string
	}{
		{"read fails with stderr", `echo "boom" >&2; exit 3`, "boom"},
		{"read fails silently", `exit 3`, "read " + MetasploitMetadataPath},
		{"empty document", `:`, "is empty"},
		{"unparseable document", `printf 'nope'`, "parse metasploit metadata"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := fakeDocker(t, tt.script+"\n")
			_, _, err := NewSandboxSource(cfg).Load(context.Background())
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want containing %q", err, tt.want)
			}
		})
	}
}

func TestSandboxSourceNilAndCancelled(t *testing.T) {
	var s *SandboxSource
	if _, _, err := s.Load(context.Background()); err == nil || !strings.Contains(err.Error(), "no sandbox source") {
		t.Errorf("nil source err = %v", err)
	}

	cfg := fakeDocker(t, "printf '%s' '"+sampleDoc+"'\n")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := NewSandboxSource(cfg).Load(ctx); err == nil {
		t.Error("cancelled context should fail the read")
	}
}

func TestLimitedWriter(t *testing.T) {
	var buf bytes.Buffer
	lw := &limitedWriter{w: &buf, remaining: 4}
	n, err := lw.Write([]byte("abcdef"))
	if err != nil || n != 4 || buf.String() != "abcd" {
		t.Fatalf("truncating write = %d, %v, %q", n, err, buf.String())
	}
	if _, err := lw.Write([]byte("x")); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Errorf("write past budget err = %v", err)
	}
}
