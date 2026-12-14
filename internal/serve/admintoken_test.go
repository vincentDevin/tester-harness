package serve

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestResolveAdminTokenExplicitWins(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin-token")
	tok, generated, err := ResolveAdminToken("  set-by-env ", path)
	if err != nil || tok != "set-by-env" || generated {
		t.Fatalf("explicit token = %q %v %v", tok, generated, err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("an explicit token must not write a token file")
	}
}

func TestResolveAdminTokenGeneratesOnceAndReuses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "admin-token")
	first, generated, err := ResolveAdminToken("", path)
	if err != nil || !generated || len(first) != 64 {
		t.Fatalf("first start should generate a 32-byte hex token: %q %v %v", first, generated, err)
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("token file mode = %v (%v), want 0600", fi.Mode().Perm(), err)
		}
	}
	again, generated, err := ResolveAdminToken("", path)
	if err != nil || generated || again != first {
		t.Fatalf("a restart must reuse the stored token: %q %v %v", again, generated, err)
	}
}

func TestResolveAdminTokenTightensLoosePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions")
	}
	path := filepath.Join(t.TempDir(), "admin-token")
	if err := os.WriteFile(path, []byte("existing\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	tok, _, err := ResolveAdminToken("", path)
	if err != nil || tok != "existing" {
		t.Fatalf("existing token = %q %v", tok, err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("a readable token file must be tightened to 0600, got %v", fi.Mode().Perm())
	}
}

func TestResolveAdminTokenFailsClosed(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs POSIX permissions that apply to the current user (root bypasses them)")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if _, _, err := ResolveAdminToken("", filepath.Join(dir, "sub", "admin-token")); err == nil {
		t.Fatal("an unwritable token location must be an error, never a fallback to no auth")
	}
}

func TestResolveAdminTokenUsesDefaultPath(t *testing.T) {
	t.Chdir(t.TempDir())
	tok, generated, err := ResolveAdminToken("", "")
	if err != nil || !generated || len(tok) != 64 {
		t.Fatalf("ResolveAdminToken default path = %q %v %v", tok, generated, err)
	}
	if _, err := os.Stat(DefaultAdminTokenFile); err != nil {
		t.Fatalf("default token file not written: %v", err)
	}
}
