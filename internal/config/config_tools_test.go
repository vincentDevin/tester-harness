package config

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadToolRoEClassRequirement(t *testing.T) {
	for name, want := range map[string]string{"h2-resilience": "resource_exhaustion", "h2-probe": ""} {
		tool, err := LoadToolFromFile(filepath.Join("..", "..", "tools", name+".yaml"))
		if err != nil {
			t.Fatal(err)
		}
		if tool.RequiresRoEClass != want {
			t.Errorf("%s requires RoE class %q, want %q", name, tool.RequiresRoEClass, want)
		}
	}
}

// TestLoadToolFromFileValid pins the full ToolConfig YAML round-trip,
// especially the fields the executor's argv builder keys on: Position as
// *int so position 0 is distinguishable from absent, Sensitive (Phase E3
// redaction marker), AllowedExitCodes, and Default's interface{} typing
// .
func TestLoadToolFromFileValid(t *testing.T) {
	tool, err := LoadToolFromFile(filepath.Join("testdata", "tool", "valid.yaml"))
	if err != nil {
		t.Fatalf("LoadToolFromFile(valid) = %v, want nil", err)
	}
	if len(tool.Aliases) != 2 || tool.Aliases[0] != "scanner-old" || tool.Aliases[1] != "scan-legacy" {
		t.Errorf("Aliases = %v, want [scanner-old scan-legacy] (D5 alias field round-trip)", tool.Aliases)
	}
	if tool.Name != "scanner" || tool.Command != "scan" {
		t.Errorf("Name/Command = %q/%q, want scanner/scan", tool.Name, tool.Command)
	}
	if len(tool.Args) != 2 || tool.Args[0] != "-v" || tool.Args[1] != "--color=never" {
		t.Errorf("Args = %v, want [-v --color=never]", tool.Args)
	}
	if tool.ShortDescription != "short desc" || !tool.Enabled {
		t.Errorf("ShortDescription/Enabled = %q/%v, want 'short desc'/true", tool.ShortDescription, tool.Enabled)
	}
	if len(tool.AllowedExitCodes) != 2 || tool.AllowedExitCodes[0] != 1 || tool.AllowedExitCodes[1] != 4 {
		t.Errorf("AllowedExitCodes = %v, want [1 4]", tool.AllowedExitCodes)
	}
	if len(tool.Parameters) != 5 {
		t.Fatalf("len(Parameters) = %d, want 5", len(tool.Parameters))
	}

	target := tool.Parameters[0]
	if !target.Required || target.Format != "positional" {
		t.Errorf("target Required/Format = %v/%q, want true/positional", target.Required, target.Format)
	}
	if target.Position == nil || *target.Position != 0 {
		t.Errorf("target.Position = %v, want non-nil *0 (position 0 must be distinguishable from absent)", target.Position)
	}

	port := tool.Parameters[1]
	if port.Position != nil {
		t.Errorf("port.Position = %v, want nil (absent)", port.Position)
	}
	if got, ok := port.Default.(int); !ok || got != 80 {
		t.Errorf("port.Default = %v (%T), want int 80", port.Default, port.Default)
	}

	password := tool.Parameters[2]
	if !password.Sensitive {
		t.Error("password.Sensitive = false, want true (Phase E3 redaction marker)")
	}
	if target.Sensitive || port.Sensitive {
		t.Error("non-secret params flagged Sensitive, want false")
	}

	mode := tool.Parameters[3]
	if len(mode.Options) != 2 || mode.Options[0] != "fast" {
		t.Errorf("mode.Options = %v, want [fast slow]", mode.Options)
	}
	if got, ok := mode.Default.(string); !ok || got != "fast" {
		t.Errorf("mode.Default = %v (%T), want string fast", mode.Default, mode.Default)
	}

	tags := tool.Parameters[4]
	if tags.Type != "array" || tags.Items != "string" || tags.Delimiter != "," {
		t.Errorf("tags Type/Items/Delimiter = %q/%q/%q, want array/string/,", tags.Type, tags.Items, tags.Delimiter)
	}
}

// TestLoadToolFromFileRequiredFields pins the validation ladder: read error,
// parse error, then name-required, then command-required. An empty file
// parses to the zero struct and therefore fails on the name check
// .
func TestLoadToolFromFileRequiredFields(t *testing.T) {
	tests := []struct {
		name    string
		fixture string
		wantErr string
	}{
		{"missing file", "does-not-exist.yaml", "failed to read file"},
		{"malformed yaml", "malformed.yaml", "failed to parse tool config"},
		{"empty file", "empty.yaml", "tool name cannot be empty"},
		{"no name", "noname.yaml", "tool name cannot be empty"},
		{"no command", "nocommand.yaml", "tool command cannot be empty"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := LoadToolFromFile(filepath.Join("testdata", "tool", tt.fixture))
			if err == nil {
				t.Fatalf("LoadToolFromFile(%s) = nil error, want %q", tt.fixture, tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("LoadToolFromFile(%s) error = %q, want it to contain %q", tt.fixture, err, tt.wantErr)
			}
		})
	}
}

// TestLoadToolsFromDirMissingDir pins the documented missing-dir contract:
// empty result, nil error.
func TestLoadToolsFromDirMissingDir(t *testing.T) {
	tools, warnings, err := LoadToolsFromDir(filepath.Join(t.TempDir(), "no-such-dir"))
	if err != nil {
		t.Fatalf("LoadToolsFromDir(missing dir) = %v, want nil", err)
	}
	if len(tools) != 0 || len(warnings) != 0 {
		t.Fatalf("tools = %d, warnings = %q, want none", len(tools), warnings)
	}
}

// TestLoadToolsFromDirWarnSkip pins the per-file warn-and-skip policy: the
// testdata/tool dir holds one valid tool among an empty, name-less,
// command-less, and malformed file — only the valid one loads, each skipped
// file is reported in the warnings, and the load as a whole never fails.
func TestLoadToolsFromDirWarnSkip(t *testing.T) {
	tools, warnings, err := LoadToolsFromDir(filepath.Join("testdata", "tool"))
	if err != nil {
		t.Fatalf("LoadToolsFromDir = %v, want nil (bad files are skipped, not fatal)", err)
	}
	if len(tools) != 1 || tools[0].Name != "scanner" {
		names := make([]string, 0, len(tools))
		for _, tool := range tools {
			names = append(names, tool.Name)
		}
		t.Fatalf("loaded tools = %v, want exactly [scanner]", names)
	}
	if len(warnings) != 4 {
		t.Errorf("warnings = %q, want one per skipped file", warnings)
	}
	for _, w := range warnings {
		if !strings.HasPrefix(w, "skipped tool file ") {
			t.Errorf("warning %q does not name the skipped file", w)
		}
	}
}
