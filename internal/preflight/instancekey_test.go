package preflight

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tester-harness/internal/instancekey"
)

func TestCheckInstanceKey(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "absent")
	if c := checkInstanceKey(missing); c.Status != StatusOK || !strings.Contains(c.Detail, "none yet") {
		t.Errorf("missing key = %+v", c)
	}
	if _, err := os.Stat(missing); err == nil {
		t.Error("the doctor generated a key")
	}

	path := filepath.Join(dir, "instance-key")
	key, _, err := instancekey.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c := checkInstanceKey(path); c.Status != StatusOK || !strings.HasPrefix(c.Detail, key.ID) || c.Name != "instance-key" {
		t.Errorf("present key = %+v", c)
	}

	bad := filepath.Join(dir, "bad")
	if err := os.WriteFile(bad, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if c := checkInstanceKey(bad); c.Status != StatusFail || c.Remedy == "" {
		t.Errorf("unreadable key = %+v", c)
	}
}
