package config

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestLoadReportsSkippedFilesWithoutPrinting: a skipped tool or role file is
// returned in Warnings and never printed. harness-stdio speaks MCP on
// stdout, so a stray line there would corrupt the protocol stream.
func TestLoadReportsSkippedFilesWithoutPrinting(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		"config.yaml":       "security:\n  tools_dir: tools\nroles_dir: roles\n",
		"tools/good.yaml":   "name: scanner\ncommand: scanner\n",
		"tools/broken.yaml": "name: [unclosed\n",
		"roles/.yaml":       "description: nameless\n",
	})

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout = w
	cfg, loadErr := Load(filepath.Join(dir, "config.yaml"))
	os.Stdout = stdout
	_ = w.Close()
	printed, _ := io.ReadAll(r)

	if loadErr != nil {
		t.Fatalf("Load = %v", loadErr)
	}
	if len(printed) != 0 {
		t.Errorf("Load printed to stdout: %q", printed)
	}
	joined := strings.Join(cfg.Warnings, "\n")
	if len(cfg.Warnings) != 2 || !strings.Contains(joined, "broken.yaml") || !strings.Contains(joined, "has no name") {
		t.Errorf("warnings = %q, want the broken tool and the nameless role", cfg.Warnings)
	}
	if len(cfg.Security.Tools) != 1 || len(cfg.Roles) != 0 {
		t.Errorf("loaded %d tools and %d roles, want 1 and 0", len(cfg.Security.Tools), len(cfg.Roles))
	}
}
