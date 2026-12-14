package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestIsProbe(t *testing.T) {
	if !isProbe("h2-probe") {
		t.Fatal("h2-probe should be known")
	}
	if isProbe("harness") {
		t.Fatal("harness is not a probe")
	}
}

func TestProbeStateRoundTrip(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HARNESS_PROBE_DIR", dir)
	a := testApp()
	st := probeState{Name: "h2-probe", PID: 123, Args: []string{"host:443"}, Started: "now", Log: "/tmp/x"}
	if err := a.writeProbeState(st); err != nil {
		t.Fatal(err)
	}
	got, err := a.readProbeState("h2-probe")
	if err != nil {
		t.Fatal(err)
	}
	if got.PID != 123 || got.Args[0] != "host:443" {
		t.Fatalf("round trip = %+v", got)
	}
	if runtime.GOOS != "windows" {
		info, _ := os.Stat(filepath.Join(dir, "h2-probe.json"))
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("state mode = %04o", info.Mode().Perm())
		}
	}
}

func TestProbeBinaryResolution(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(root, "bin", "h2-probe")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	a := testApp()
	a.root = root
	if got := a.probeBinary("h2-probe"); got != bin {
		t.Fatalf("probeBinary = %q, want %q", got, bin)
	}
	if got := a.probeBinary("missing"); got != "" {
		t.Fatalf("missing binary resolved to %q", got)
	}
}

func TestProcessAliveForSelf(t *testing.T) {
	if !processAlive(os.Getpid()) {
		t.Fatal("our own process should be alive")
	}
	if processAlive(0) {
		t.Fatal("pid 0 is not a live probe")
	}
}
