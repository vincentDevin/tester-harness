package instancekey

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"tester-harness/internal/attest"
)

func TestLoadGeneratesOnceThenReuses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "instance-key")
	first, generated, err := Load(path)
	if err != nil || !generated {
		t.Fatalf("first Load = %v, generated %v", err, generated)
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("key file mode = %v, %v; want 0600", fi.Mode().Perm(), err)
		}
	}
	again, generated, err := Load(path)
	if err != nil || generated || again.ID != first.ID || !again.Public.Equal(first.Public) {
		t.Fatalf("second Load = %+v, generated %v, %v; want the same key", again, generated, err)
	}
	if len(first.ID) != 64 {
		t.Errorf("key id %q is not a SHA-256 hex digest", first.ID)
	}
}

func TestLoadTightensMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file modes are not permissions on Windows")
	}
	path := filepath.Join(t.TempDir(), "instance-key")
	if _, _, err := Load(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Load(path); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode after Load = %v, want 0600", fi.Mode().Perm())
	}
}

// A key that cannot be restricted to its owner is refused, not used as it is.
func TestLoadRefusesAKeyItCannotRestrict(t *testing.T) {
	path := filepath.Join(t.TempDir(), "instance-key")
	if _, _, err := Load(path); err != nil {
		t.Fatal(err)
	}
	orig := chmod
	t.Cleanup(func() { chmod = orig })
	chmod = func(string, fs.FileMode) error { return fs.ErrPermission }
	if key, _, err := Load(path); key != nil || !errors.Is(err, fs.ErrPermission) {
		t.Errorf("Load of a key it cannot restrict = %v, %v", key, err)
	}
}

// A file that holds no usable key is refused and left as it is.
func TestLoadRefusesAndKeepsABadFile(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(ec)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		body []byte
		want string
	}{
		"not PEM":       {[]byte("not a key"), "not a PEM private key"},
		"another PEM":   {pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1}}), "not a PEM private key"},
		"not PKCS#8":    {pem.EncodeToMemory(&pem.Block{Type: pemType, Bytes: []byte{1, 2}}), "instance key"},
		"an ECDSA key":  {pem.EncodeToMemory(&pem.Block{Type: pemType, Bytes: der}), "not an Ed25519 key"},
		"an empty file": {nil, "not a PEM private key"},
	} {
		path := filepath.Join(t.TempDir(), "instance-key")
		if err := os.WriteFile(path, c.body, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := Load(path); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", name, err, c.want)
		}
		if got, _ := os.ReadFile(path); string(got) != string(c.body) {
			t.Errorf("%s: the file was replaced", name)
		}
	}
}

func TestReadMissingAndUnwritable(t *testing.T) {
	dir := t.TempDir()
	if _, err := Read(filepath.Join(dir, "absent")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Read of a missing file = %v, want fs.ErrNotExist", err)
	}
	// A file where the key's directory should be.
	blocker := filepath.Join(dir, "file")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Load(filepath.Join(blocker, "instance-key")); err == nil {
		t.Error("Load under a file succeeded")
	}
	if runtime.GOOS == "windows" {
		return
	}
	// A dangling link where the key's directory should be: nothing to read,
	// and no directory can be made there, even by root.
	link := filepath.Join(dir, "keys")
	if err := os.Symlink(filepath.Join(dir, "missing"), link); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Load(filepath.Join(link, "instance-key")); err == nil || !strings.Contains(err.Error(), "directory") {
		t.Errorf("Load under a dangling directory link = %v", err)
	}
	if os.Geteuid() == 0 {
		return // root writes through directory modes
	}
	ro := filepath.Join(dir, "ro")
	if err := os.Mkdir(ro, 0o500); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Load(filepath.Join(ro, "instance-key")); err == nil || !strings.Contains(err.Error(), "create instance key") {
		t.Errorf("Load in a read-only directory = %v", err)
	}
}

// A dangling symlink at the key's path is not followed to create the key
// somewhere else.
func TestLoadDoesNotFollowADanglingLink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	dir := t.TempDir()
	elsewhere := filepath.Join(dir, "elsewhere")
	path := filepath.Join(dir, "instance-key")
	if err := os.Symlink(elsewhere, path); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Load(path); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Load through a dangling link = %v, want fs.ErrNotExist", err)
	}
	if _, err := os.Stat(elsewhere); !errors.Is(err, fs.ErrNotExist) {
		t.Error("a key was created at the link's target")
	}
}

// When another process creates the key between our read and our create, its
// key is the one used.
func TestCreateLosesTheRace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "instance-key")
	theirs, err := create(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := create(path); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("second create = %v, want fs.ErrExist", err)
	}
	got, err := Read(path)
	if err != nil || got.ID != theirs.ID {
		t.Errorf("Read after the race = %v, %v", got, err)
	}
}

func TestPath(t *testing.T) {
	t.Setenv("HARNESS_INSTANCE_KEY_FILE", "")
	if Path() != DefaultFile {
		t.Errorf("default path = %q", Path())
	}
	t.Setenv("HARNESS_INSTANCE_KEY_FILE", "/srv/keys/k")
	if Path() != "/srv/keys/k" {
		t.Errorf("configured path = %q", Path())
	}
}

// What the key signs verifies against its public half, and names it.
func TestKeySigns(t *testing.T) {
	key, _, err := Load(filepath.Join(t.TempDir(), "instance-key"))
	if err != nil {
		t.Fatal(err)
	}
	env, err := key.Sign(attest.KindBundleManifest, map[string]string{"sha256": "00"}, time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	if stmt, err := attest.VerifyInstance(env, key.Public, attest.KindBundleManifest); err != nil || stmt.KeyID != key.ID {
		t.Errorf("signed statement = %+v, %v", stmt, err)
	}
}

func TestDeriveKeyIsPurposeBound(t *testing.T) {
	key, _, err := Load(filepath.Join(t.TempDir(), "instance-key"))
	if err != nil {
		t.Fatal(err)
	}
	a := key.DeriveKey("captured-secrets:v1")
	b := key.DeriveKey("captured-secrets:v1")
	c := key.DeriveKey("other-purpose")
	if len(a) != 32 || !bytes.Equal(a, b) || bytes.Equal(a, c) {
		t.Fatalf("DeriveKey = %x / %x / %x, want deterministic 32-byte keys bound to the purpose", a, b, c)
	}
}
