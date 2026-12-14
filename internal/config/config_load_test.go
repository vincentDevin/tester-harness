package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// copyToTemp copies the testdata file at rel into a fresh t.TempDir() and
// returns the copy's path. Fixtures with a blank (or absent) auth.password
// MUST be loaded through a copy: Load rewrites its input file when it
// generates a password, and committed fixtures must never be mutated
// .
func copyToTemp(t *testing.T, rel string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", rel))
	if err != nil {
		t.Fatalf("read fixture %s: %v", rel, err)
	}
	dst := filepath.Join(t.TempDir(), filepath.Base(rel))
	if err := os.WriteFile(dst, data, 0644); err != nil {
		t.Fatalf("write temp copy of %s: %v", rel, err)
	}
	return dst
}

// TestLoadMissingFile pins the read-failure contract: a nonexistent path is a
// hard error wrapping the os error, not a silent default.
func TestLoadMissingFile(t *testing.T) {
	_, err := Load(filepath.Join(t.TempDir(), "nope.yaml"))
	if err == nil {
		t.Fatal("Load(missing file) = nil error, want failed-to-read error")
	}
	if !strings.Contains(err.Error(), "failed to read config file") {
		t.Fatalf("Load(missing file) error = %q, want it to contain %q", err, "failed to read config file")
	}
}

// TestLoadMalformedYAML pins the parse-failure contract.
func TestLoadMalformedYAML(t *testing.T) {
	_, err := Load(filepath.Join("testdata", "load", "malformed.yaml"))
	if err == nil {
		t.Fatal("Load(malformed yaml) = nil error, want parse error")
	}
	if !strings.Contains(err.Error(), "failed to parse config file") {
		t.Fatalf("Load(malformed yaml) error = %q, want it to contain %q", err, "failed to parse config file")
	}
}

// TestLoadEmptyFile pins that an empty config file is NOT an error: the zero
// Config flows through with SessionDurationHours defaulted to 12 and a
// non-nil empty Roles map (callers range it unguarded). Loaded via a temp
// copy because the blank password triggers the in-place rewrite
// .
func TestLoadEmptyFile(t *testing.T) {
	cfg, err := Load(copyToTemp(t, "load/empty.yaml"))
	if err != nil {
		t.Fatalf("Load(empty file) = %v, want nil", err)
	}
	if cfg.Roles == nil {
		t.Error("Roles = nil, want non-nil empty map (no roles_dir, no inline roles)")
	}
	if len(cfg.Roles) != 0 {
		t.Errorf("len(Roles) = %d, want 0", len(cfg.Roles))
	}
}

// TestLoadUnknownKeysIgnored pins the non-strict yaml decode: unknown
// top-level and nested keys are silently dropped, known siblings still parse
// . A future switch to KnownFields/strict decoding
// would be a behavior change this test makes visible.
func TestLoadUnknownKeysIgnored(t *testing.T) {
	cfg, err := Load(filepath.Join("testdata", "load", "unknown-keys.yaml"))
	if err != nil {
		t.Fatalf("Load(unknown keys) = %v, want nil (non-strict decode)", err)
	}
	if cfg.Server.Host != "127.0.0.1" || cfg.Server.Port != 9999 {
		t.Errorf("Server = %+v, want host 127.0.0.1 port 9999 (siblings of unknown keys must parse)", cfg.Server)
	}
}

// TestLoadDirsMergeAndRoles pins the directory-loading contract end to end
// :
//   - relative tools_dir/roles_dir resolve against the config FILE's
//     directory, not the process CWD;
//   - dir tools beat same-named main-config tools, main-config-only tools are
//     appended;
//   - intra-dir duplicate names are NOT deduped (both copies kept);
//   - malformed / command-less files are warn-and-skipped without failing the
//     load, and roles key by their name: field (".yml" + space filenames
//     included).
func TestLoadDirsMergeAndRoles(t *testing.T) {
	cfg, err := Load(filepath.Join("testdata", "load", "dirs", "config.yaml"))
	if err != nil {
		t.Fatalf("Load(dirs/config.yaml) = %v, want nil", err)
	}

	// Tools: dup-nmap + hydra + nmap from the dir (malformed + nocommand
	// skipped), then main-only appended. The main-config nmap must lose.
	if len(cfg.Security.Tools) != 4 {
		names := make([]string, 0, len(cfg.Security.Tools))
		for _, tool := range cfg.Security.Tools {
			names = append(names, tool.Name)
		}
		t.Fatalf("len(Security.Tools) = %d (%v), want 4 (2x dir nmap + hydra + main-only)", len(cfg.Security.Tools), names)
	}
	nmapCount := 0
	var sawHydra, sawMainOnly bool
	for _, tool := range cfg.Security.Tools {
		switch tool.Name {
		case "nmap":
			nmapCount++
			if tool.Command == "main-nmap" {
				t.Errorf("main-config nmap survived the merge (command %q); dir copies must win", tool.Command)
			}
		case "hydra":
			sawHydra = true
			if len(tool.Parameters) != 2 || !tool.Parameters[1].Sensitive {
				t.Errorf("hydra parameters = %+v, want 2 params with password sensitive", tool.Parameters)
			}
		case "main-only":
			sawMainOnly = true
		}
	}
	if nmapCount != 2 {
		t.Errorf("nmap entries = %d, want 2 (intra-dir duplicates are kept, pinned as-is)", nmapCount)
	}
	if !sawHydra || !sawMainOnly {
		t.Errorf("sawHydra=%v sawMainOnly=%v, want both", sawHydra, sawMainOnly)
	}

	// Roles: Default + "Lab Pentester" (.yml, space in filename), malformed
	// sibling skipped. Read through the P0-2 accessors.
	if len(cfg.RolesSnapshot()) != 2 {
		t.Fatalf("len(Roles) = %d (%v), want 2", len(cfg.RolesSnapshot()), roleNames(cfg))
	}
	if _, ok := cfg.GetRole("Default"); !ok {
		t.Error("role Default missing")
	}
	lab, ok := cfg.GetRole("Lab Pentester")
	if !ok {
		t.Fatal("role \"Lab Pentester\" missing (.yml + space filename must load)")
	}
	if len(lab.Skills) != 1 || lab.Skills[0] != "sql-injection-testing" {
		t.Errorf("Lab Pentester skills = %v, want [sql-injection-testing]", lab.Skills)
	}
}

func roleNames(cfg *Config) []string {
	names := make([]string, 0)
	for name := range cfg.RolesSnapshot() {
		names = append(names, name)
	}
	return names
}

// TestLoadMissingDirsFallBack pins that nonexistent tools_dir/roles_dir are
// NOT errors: the main-config tools survive as the only tools and Roles is an
// empty non-nil map.
func TestLoadMissingDirsFallBack(t *testing.T) {
	cfg, err := Load(filepath.Join("testdata", "load", "missing-dirs.yaml"))
	if err != nil {
		t.Fatalf("Load(missing-dirs) = %v, want nil", err)
	}
	if len(cfg.Security.Tools) != 1 || cfg.Security.Tools[0].Name != "fallback-tool" {
		t.Errorf("Security.Tools = %+v, want exactly the main-config fallback-tool", cfg.Security.Tools)
	}
	if cfg.Roles == nil || len(cfg.Roles) != 0 {
		t.Errorf("Roles = %v, want empty non-nil map (missing roles_dir)", cfg.Roles)
	}
}
