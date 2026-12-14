package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeTree writes files (slash-separated relative paths) under root. A path
// ending in "/" creates a directory.
func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, body := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if strings.HasSuffix(rel, "/") {
			if err := os.MkdirAll(p, 0o755); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLoadDirErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		yaml    string
		wantErr []string
	}{
		{"tools_dir is a file", "security:\n  tools_dir: not-a-dir\n",
			[]string{"failed to load tool configs from directory", "failed to read tools directory"}},
		{"roles_dir is a file", "roles_dir: not-a-dir\n",
			[]string{"failed to load role configs from directory", "failed to read roles directory"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			writeTree(t, dir, map[string]string{"config.yaml": tt.yaml, "not-a-dir": "plain file"})
			_, err := Load(filepath.Join(dir, "config.yaml"))
			if err == nil {
				t.Fatalf("Load = nil error, want %v", tt.wantErr)
			}
			for _, want := range tt.wantErr {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("Load error = %q, want it to contain %q", err, want)
				}
			}
		})
	}
}

func TestLoadAbsoluteDirs(t *testing.T) {
	t.Parallel()
	ext := t.TempDir()
	writeTree(t, ext, map[string]string{
		"tools/scan.yml":    "name: scan\ncommand: scan\nenabled: true\n",
		"roles/recon.yaml":  "name: recon\nenabled: true\nopsec: normal\n",
		"roles/ignored.txt": "name: nope\n",
	})
	cfgDir := t.TempDir()
	// Single-quoted YAML keeps Windows backslashes literal.
	cfgYAML := "security:\n  tools_dir: '" + filepath.Join(ext, "tools") + "'\n" +
		"roles_dir: '" + filepath.Join(ext, "roles") + "'\n" +
		"roles:\n  inline: {name: inline}\n"
	writeTree(t, cfgDir, map[string]string{"config.yaml": cfgYAML})

	cfg, err := Load(filepath.Join(cfgDir, "config.yaml"))
	if err != nil {
		t.Fatalf("Load = %v", err)
	}
	if len(cfg.Security.Tools) != 1 || cfg.Security.Tools[0].Name != "scan" {
		t.Errorf("tools = %+v, want [scan] from the absolute tools_dir", cfg.Security.Tools)
	}
	roles := cfg.RolesSnapshot()
	if len(roles) != 1 || cfg.RolePosture("recon") != "normal" {
		t.Errorf("roles = %v, want only recon: roles_dir replaces inline roles", roles)
	}
}

func TestLoadInlineRolesWithoutRolesDir(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		"config.yaml": "roles:\n  recon:\n    name: recon\n    tools: [nmap]\n    opsec: paranoid\n",
	})
	cfg, err := Load(filepath.Join(dir, "config.yaml"))
	if err != nil {
		t.Fatalf("Load = %v", err)
	}
	if got := cfg.RoleTools("recon"); len(got) != 1 || got[0] != "nmap" {
		t.Errorf("RoleTools(recon) = %v, want [nmap]", got)
	}
	if got := cfg.RolePosture("recon"); got != "paranoid" {
		t.Errorf("RolePosture(recon) = %q, want paranoid", got)
	}
	if snap := cfg.OpenAISnapshot(); snap == nil || *snap != (OpenAIConfig{}) {
		t.Errorf("OpenAISnapshot after Load = %+v, want zero (openai is not read from yaml)", snap)
	}
}

func TestLoadToolsFromDirSkipsNonYAML(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		"a.yaml":        "name: a\ncommand: a\n",
		"b.yml":         "name: b\ncommand: b\n",
		"README.md":     "name: readme\ncommand: x\n",
		"c.yaml.bak":    "name: bak\ncommand: x\n",
		"nested.yaml/":  "",
		"sub/deep.yaml": "name: deep\ncommand: x\n",
	})
	tools, _, err := LoadToolsFromDir(dir)
	if err != nil {
		t.Fatalf("LoadToolsFromDir = %v", err)
	}
	var names []string
	for _, tool := range tools {
		names = append(names, tool.Name)
	}
	if strings.Join(names, ",") != "a,b" {
		t.Errorf("tools = %v, want [a b] (no recursion, .yaml/.yml only)", names)
	}
}

func TestLoadFromDirReadErrors(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadToolsFromDir(file); err == nil || !strings.Contains(err.Error(), "failed to read tools directory") {
		t.Errorf("LoadToolsFromDir(file) = %v, want read error", err)
	}
	if _, _, err := LoadRolesFromDir(file); err == nil || !strings.Contains(err.Error(), "failed to read roles directory") {
		t.Errorf("LoadRolesFromDir(file) = %v, want read error", err)
	}
}

func TestLoadRolesFromDirSkipsAndFallbacks(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		"named.yaml":     "name: Custom Name\n",
		"from-file.yml":  "description: no name field\n",
		"notes.txt":      "name: notes\n",
		"nested.yaml/":   "",
		"sub/deep.yaml":  "name: deep\n",
		"malformed.yaml": "name: [unclosed\n",
		// A bare ".yaml" names no role and its stem is empty: skipped.
		".yaml": "description: dotfile\n",
	})
	roles, warnings, err := LoadRolesFromDir(dir)
	if err != nil {
		t.Fatalf("LoadRolesFromDir = %v", err)
	}
	if len(roles) != 2 {
		t.Fatalf("roles = %v, want Custom Name and from-file", roles)
	}
	joined := strings.Join(warnings, "\n")
	if len(warnings) != 2 || !strings.Contains(joined, "malformed.yaml") || !strings.Contains(joined, "has no name") {
		t.Errorf("warnings = %q, want the malformed and the nameless file", warnings)
	}
	if _, ok := roles["Custom Name"]; !ok {
		t.Error("role keyed by name: field missing")
	}
	if r, ok := roles["from-file"]; !ok || r.Name != "from-file" {
		t.Errorf("filename fallback role = %+v (present=%v)", r, ok)
	}
	if _, ok := roles[""]; ok {
		t.Error("a role loaded under the empty name")
	}
}

func TestLoadRoleFromFileErrors(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{"bad.yaml": "tools: {not: [a list\n"})
	tests := []struct {
		file    string
		wantErr string
	}{
		{"missing.yaml", "failed to read file"},
		{"bad.yaml", "failed to parse role config"},
	}
	for _, tt := range tests {
		_, err := LoadRoleFromFile(filepath.Join(dir, tt.file))
		if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
			t.Errorf("LoadRoleFromFile(%s) = %v, want %q", tt.file, err, tt.wantErr)
		}
	}
}

// Malformed escapes are left verbatim rather than rejected.
func TestLoadRoleFromFileIconEdgeCases(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		icon string // raw YAML scalar
		want string
	}{
		{"short 8-hex escape", `'\U1F3C6'`, `\U1F3C6`},
		{"bad 8-hex digits", `'\UZZZZZZZZ'`, `\UZZZZZZZZ`},
		{"short 4-hex escape", `'\u26A'`, `\u26A`},
		{"bad 4-hex digits", `'\uXYZW'`, `\uXYZW`},
		{"other escape letter", `'\x41'`, `\x41`},
		{"too short", `'\U'`, `\U`},
		{"extra quotes stripped", `'"\u26A1"'`, "⚡"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := filepath.Join(t.TempDir(), "r.yaml")
			if err := os.WriteFile(p, []byte("name: r\nicon: "+tt.icon+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			role, err := LoadRoleFromFile(p)
			if err != nil {
				t.Fatalf("LoadRoleFromFile = %v", err)
			}
			if role.Icon != tt.want {
				t.Errorf("Icon = %q, want %q", role.Icon, tt.want)
			}
		})
	}
}

func TestRoleAccessorsMissingRole(t *testing.T) {
	t.Parallel()
	cfg := &Config{}
	if got := cfg.RolePosture("ghost"); got != "" {
		t.Errorf("RolePosture(missing) = %q, want empty", got)
	}
	if got := cfg.RoleTools("ghost"); got != nil {
		t.Errorf("RoleTools(missing) = %v, want nil", got)
	}
	if got := cfg.RoleTargetContext("ghost"); got.Enabled || got.MaxFindings != 0 || got.Categories != nil {
		t.Errorf("RoleTargetContext(missing) = %+v, want zero", got)
	}

	cfg.SetRole("quiet", RoleConfig{Opsec: "stealth", TargetContext: RoleTargetContextConfig{Enabled: true, MaxFindings: 3}})
	if got := cfg.RolePosture("quiet"); got != "stealth" {
		t.Errorf("RolePosture(quiet) = %q, want stealth", got)
	}
	if got := cfg.RoleTargetContext("quiet"); !got.Enabled || got.MaxFindings != 3 {
		t.Errorf("RoleTargetContext(quiet) = %+v", got)
	}
	cfg.DeleteRoleEntry("quiet")
	if _, ok := cfg.GetRole("quiet"); ok {
		t.Error("role still present after DeleteRoleEntry")
	}
}

// Without SetOpenAI the snapshot is a copy of the plain field.
func TestOpenAISnapshotFallback(t *testing.T) {
	t.Parallel()
	cfg := &Config{OpenAI: OpenAIConfig{APIKey: "k", BaseURL: "https://api.example.com/v1", Model: "m"}}
	snap := cfg.OpenAISnapshot()
	if snap.APIKey != "k" || snap.BaseURL != "https://api.example.com/v1" || snap.Model != "m" {
		t.Fatalf("OpenAISnapshot = %+v", snap)
	}
	snap.Model = "changed"
	if cfg.OpenAI.Model != "m" {
		t.Error("snapshot must be a copy, not an alias of cfg.OpenAI")
	}

	cfg.SetOpenAI(OpenAIConfig{Model: "set"})
	if got := cfg.OpenAISnapshot().Model; got != "set" {
		t.Errorf("after SetOpenAI, snapshot Model = %q, want set", got)
	}
}
