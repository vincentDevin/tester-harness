package config

import (
	"path/filepath"
	"testing"
)

// TestLoadRoleFromFileValid pins the full RoleConfig YAML round-trip,
// including the deprecated-but-still-parsed MCPs field and the
// TargetContext block (the ACL inputs the audit flags as the package's
// highest-value surface; ).
func TestLoadRoleFromFileValid(t *testing.T) {
	role, err := LoadRoleFromFile(filepath.Join("testdata", "role", "valid.yaml"))
	if err != nil {
		t.Fatalf("LoadRoleFromFile(valid) = %v, want nil", err)
	}
	if role.Name != "Recon Role" || !role.Enabled {
		t.Errorf("Name/Enabled = %q/%v, want 'Recon Role'/true", role.Name, role.Enabled)
	}
	if len(role.Tools) != 2 || role.Tools[0] != "nmap" || role.Tools[1] != "subfinder" {
		t.Errorf("Tools = %v, want [nmap subfinder]", role.Tools)
	}
	if len(role.MCPs) != 1 || role.MCPs[0] != "legacy-server" {
		t.Errorf("MCPs = %v, want [legacy-server] (deprecated field must still parse)", role.MCPs)
	}
	if len(role.Skills) != 1 || role.Skills[0] != "recon-basics" {
		t.Errorf("Skills = %v, want [recon-basics]", role.Skills)
	}
	if role.WorkflowPath != "workflows/recon.md" {
		t.Errorf("WorkflowPath = %q, want workflows/recon.md", role.WorkflowPath)
	}
	if role.Icon != "🔍" {
		t.Errorf("Icon = %q, want 🔍 (double-quoted \\U escape)", role.Icon)
	}
	tc := role.TargetContext
	if !tc.Enabled || tc.MaxFindings != 5 || len(tc.Categories) != 2 {
		t.Errorf("TargetContext = %+v, want enabled, max_findings 5, 2 categories", tc)
	}
}

// TestLoadRoleFromFileNameFallback pins the filename fallback when name: is
// absent — an empty file is NOT an error; Name becomes the filename minus
// .yaml/.yml.
func TestLoadRoleFromFileNameFallback(t *testing.T) {
	empty, err := LoadRoleFromFile(filepath.Join("testdata", "role", "empty.yaml"))
	if err != nil {
		t.Fatalf("LoadRoleFromFile(empty.yaml) = %v, want nil (empty role files are legal)", err)
	}
	if empty.Name != "empty" {
		t.Errorf("Name = %q, want 'empty' (filename fallback)", empty.Name)
	}

	noname, err := LoadRoleFromFile(filepath.Join("testdata", "role", "noname.yml"))
	if err != nil {
		t.Fatalf("LoadRoleFromFile(noname.yml) = %v, want nil", err)
	}
	if noname.Name != "noname" {
		t.Errorf("Name = %q, want 'noname' (.yml extension stripped too)", noname.Name)
	}
}

// TestLoadRoleFromFileIconEscapes pins the manual icon decoder: yaml.v3 does
// not decode \U/\u escapes in single-quoted scalars, so LoadRoleFromFile
// does it by hand; literal emoji pass through untouched.
func TestLoadRoleFromFileIconEscapes(t *testing.T) {
	tests := []struct {
		fixture string
		want    string
	}{
		{"icon-escape-8hex.yaml", "🏆"}, // single-quoted \U0001F3C6 (8-hex)
		{"icon-escape-4hex.yaml", "⚡"}, // single-quoted 4-hex escape u26A1
		{"icon-plain.yaml", "🔵"},       // literal emoji, no escape
	}
	for _, tt := range tests {
		t.Run(tt.fixture, func(t *testing.T) {
			role, err := LoadRoleFromFile(filepath.Join("testdata", "role", tt.fixture))
			if err != nil {
				t.Fatalf("LoadRoleFromFile(%s) = %v, want nil", tt.fixture, err)
			}
			if role.Icon != tt.want {
				t.Errorf("Icon = %q, want %q", role.Icon, tt.want)
			}
		})
	}
}

// TestLoadRolesFromDirMissingDir pins: missing dir -> empty map, nil error
// .
func TestLoadRolesFromDirMissingDir(t *testing.T) {
	roles, _, err := LoadRolesFromDir(filepath.Join(t.TempDir(), "no-such-dir"))
	if err != nil {
		t.Fatalf("LoadRolesFromDir(missing dir) = %v, want nil", err)
	}
	if len(roles) != 0 {
		t.Fatalf("len(roles) = %d, want 0", len(roles))
	}
}

// TestLoadRolesFromDirDuplicateNameLastWins pins the silent last-wins
// semantics when two files declare the same name: — files load in ReadDir
// (lexicographic) order, so b-second.yaml overwrites a-first.yaml's entry.
// Pinned AS-IS; making this an error would be a behavior
// change for a later phase.
func TestLoadRolesFromDirDuplicateNameLastWins(t *testing.T) {
	roles, _, err := LoadRolesFromDir(filepath.Join("testdata", "roles-dup"))
	if err != nil {
		t.Fatalf("LoadRolesFromDir(roles-dup) = %v, want nil", err)
	}
	if len(roles) != 1 {
		t.Fatalf("len(roles) = %d, want 1 (both files share name Dup)", len(roles))
	}
	dup, ok := roles["Dup"]
	if !ok {
		t.Fatal("role Dup missing")
	}
	if dup.Description != "from b-second" {
		t.Errorf("Description = %q, want 'from b-second' (lexicographically last file wins)", dup.Description)
	}
}

// TestLoadRolesFromDirSkipsAndKeys pins, at the directory level, that a
// malformed sibling is warn-and-skipped and that entries key by the role's
// name: field — including from a space-containing .yml filename
// .
func TestLoadRolesFromDirSkipsAndKeys(t *testing.T) {
	roles, _, err := LoadRolesFromDir(filepath.Join("testdata", "load", "dirs", "roles"))
	if err != nil {
		t.Fatalf("LoadRolesFromDir(dirs/roles) = %v, want nil", err)
	}
	if len(roles) != 2 {
		names := make([]string, 0, len(roles))
		for name := range roles {
			names = append(names, name)
		}
		t.Fatalf("roles = %v, want exactly [Default, Lab Pentester] (malformed skipped)", names)
	}
	if _, ok := roles["Default"]; !ok {
		t.Error("role Default missing")
	}
	if _, ok := roles["Lab Pentester"]; !ok {
		t.Error("role 'Lab Pentester' missing")
	}
}
