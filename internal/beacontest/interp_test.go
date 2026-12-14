package beacontest

import "testing"

// TestInterpreterForEveryCatalogTechnique pins the interpreter selected for
// every technique in the catalog. Windows techniques (reg/schtasks command
// lines) must dispatch to cmd, never sh; Linux and macOS techniques run under
// sh. This table is the regression guard the fix for the sh-only runner needs:
// a new non-Linux technique with the wrong interpreter fails here.
func TestInterpreterForEveryCatalogTechnique(t *testing.T) {
	want := map[string]string{
		"linux":   "sh",
		"darwin":  "sh",
		"windows": "cmd",
	}
	for _, tech := range Catalog() {
		exp, ok := want[tech.OS]
		if !ok {
			t.Fatalf("technique %q has unhandled OS %q — extend Interpreter and this table", tech.ID, tech.OS)
		}
		if got := Interpreter(tech.OS); got != exp {
			t.Errorf("Interpreter(%q) for technique %q = %q, want %q", tech.OS, tech.ID, got, exp)
		}
		if tech.OS != "linux" && tech.OS != "darwin" && Interpreter(tech.OS) == "sh" {
			t.Errorf("non-POSIX technique %q (%s) must not run under sh", tech.ID, tech.OS)
		}
	}
}

func TestInterpreterSelection(t *testing.T) {
	for _, tc := range []struct {
		os, want string
	}{
		{"windows", "cmd"},
		{"Windows", "cmd"},
		{"  WINDOWS  ", "cmd"},
		{"linux", "sh"},
		{"darwin", "sh"},
		{"", "sh"},
		{"plan9", "sh"},
	} {
		if got := Interpreter(tc.os); got != tc.want {
			t.Errorf("Interpreter(%q) = %q, want %q", tc.os, got, tc.want)
		}
	}
}

// InterpreterImage is the conventional path a process log shows for each
// interpreter the runner uses.
func TestInterpreterImage(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{"sh": "/bin/sh", "cmd": `C:\Windows\System32\cmd.exe`} {
		if got := InterpreterImage(name); got != want {
			t.Errorf("InterpreterImage(%q) = %q, want %q", name, got, want)
		}
	}
}
