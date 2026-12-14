package capture

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func newTestCA(t *testing.T) *CA {
	t.Helper()
	ca, err := NewCA("test capture CA", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

func TestCAMintsLeavesItsHoldersTrust(t *testing.T) {
	t.Parallel()
	ca := newTestCA(t)
	loaded, err := LoadCA(ca.PEM())
	if err != nil || !bytes.Equal(loaded.CertPEM(), ca.CertPEM()) {
		t.Fatalf("LoadCA = %v", err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca.CertPEM())
	for _, host := range []string{"app.example.com", "192.0.2.10"} {
		leaf, err := loaded.Leaf(host)
		if err != nil {
			t.Fatal(err)
		}
		cert, _ := x509.ParseCertificate(leaf.Certificate[0])
		if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, DNSName: host}); err != nil {
			t.Errorf("leaf for %s does not verify: %v", host, err)
		}
		if again, _ := loaded.Leaf(host); again != leaf {
			t.Errorf("leaf for %s minted twice", host)
		}
	}
	// A certificate names hosts in ASCII: a Unicode name must come as punycode.
	if leaf, err := loaded.Leaf("bücher.example"); err == nil {
		t.Errorf("minted %v for a name no certificate can carry", leaf)
	}
	other := newTestCA(t)
	mixed := append(ca.CertPEM(), other.PEM()[len(other.CertPEM()):]...)
	for name, data := range map[string][]byte{"nothing": nil, "a certificate alone": ca.CertPEM(), "another CA's key": mixed} {
		if _, err := LoadCA(data); err == nil {
			t.Errorf("%s loaded as a CA", name)
		}
	}
}

func TestLoadOrCreateCA(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "keys", "capture-ca.pem")
	ca, created, err := LoadOrCreateCA(path, "c", time.Now())
	if err != nil || !created {
		t.Fatalf("first = %v, created %v", err, created)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
			t.Errorf("mode = %v", fi.Mode().Perm())
		}
	}
	again, created, err := LoadOrCreateCA(path, "c", time.Now())
	if err != nil || created || !bytes.Equal(again.CertPEM(), ca.CertPEM()) {
		t.Errorf("second = %v, created %v", err, created)
	}
	bad := filepath.Join(t.TempDir(), "bad.pem")
	_ = os.WriteFile(bad, []byte("not a CA"), 0o600)
	if _, _, err := LoadOrCreateCA(bad, "c", time.Now()); err == nil {
		t.Error("a file holding no CA was used")
	}
	if got, _ := os.ReadFile(bad); string(got) != "not a CA" {
		t.Error("a file holding no CA was replaced")
	}
}

// The spool gives each exchange once, oldest first.
func TestSpoolDrainsEachExchangeOnce(t *testing.T) {
	t.Parallel()
	s := Spool{Dir: t.TempDir()}
	base := time.Unix(1700000000, 0)
	for i, id := range []string{"b", "a", "c"} {
		if err := s.Put(Exchange{ID: id, StartedAt: base.Add(time.Duration(i) * time.Second), Host: "h"}); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	if n, err := s.Drain(&out, 2); err != nil || n != 2 {
		t.Fatalf("Drain = %d, %v", n, err)
	}
	var ids []string
	for line := range strings.SplitSeq(strings.TrimSpace(out.String()), "\n") {
		var ex Exchange
		if err := json.Unmarshal([]byte(line), &ex); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, ex.ID)
	}
	if strings.Join(ids, ",") != "b,a" {
		t.Errorf("drained %v, want the two oldest", ids)
	}
	out.Reset()
	if n, _ := s.Drain(&out, 10); n != 1 || !strings.Contains(out.String(), `"id":"c"`) {
		t.Errorf("second drain = %d %q", n, out.String())
	}
	if n, _ := s.Drain(&out, 10); n != 0 {
		t.Errorf("an empty spool drained %d", n)
	}
	if _, err := (Spool{Dir: filepath.Join(t.TempDir(), "absent")}).Drain(&out, 1); err == nil {
		t.Error("a missing spool drained")
	}
}

func TestLoadCARefusals(t *testing.T) {
	t.Parallel()
	ca := newTestCA(t)
	leaf, err := ca.Leaf("app.example.com")
	if err != nil {
		t.Fatal(err)
	}
	leafKey, _ := x509.MarshalPKCS8PrivateKey(leaf.PrivateKey)
	_, edKey, _ := ed25519.GenerateKey(nil)
	edDER, _ := x509.MarshalPKCS8PrivateKey(edKey)
	block := func(typ string, der []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}) }
	for name, data := range map[string][]byte{
		"a leaf, not a CA":          append(block("CERTIFICATE", leaf.Certificate[0]), block("PRIVATE KEY", leafKey)...),
		"an Ed25519 key":            append(ca.CertPEM(), block("PRIVATE KEY", edDER)...),
		"a key that is not":         append(ca.CertPEM(), block("PRIVATE KEY", []byte{1, 2})...),
		"a certificate that is not": append(block("CERTIFICATE", []byte{1, 2}), block("PRIVATE KEY", leafKey)...),
	} {
		if _, err := LoadCA(data); err == nil {
			t.Errorf("%s loaded as a CA", name)
		}
	}
}

func TestLoadOrCreateCAUnusablePaths(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if _, _, err := LoadOrCreateCA(dir, "c", time.Now()); err == nil {
		t.Error("a directory was read as a CA")
	}
	if _, _, err := LoadOrCreateCA("", "c", time.Now()); err == nil {
		t.Error("a CA was made at an empty path")
	}
	file := filepath.Join(dir, "file")
	_ = os.WriteFile(file, nil, 0o600)
	if _, _, err := LoadOrCreateCA(filepath.Join(file, "sub", "ca.pem"), "c", time.Now()); err == nil {
		t.Error("a CA was made under a file")
	}
	if runtime.GOOS == "windows" {
		return
	}
	link := filepath.Join(dir, "link.pem")
	if err := os.Symlink(filepath.Join(dir, "missing"), link); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadOrCreateCA(link, "c", time.Now()); err == nil {
		t.Error("a CA was made through a dangling link")
	}
	if _, err := os.Stat(filepath.Join(dir, "missing")); err == nil {
		t.Error("the link's target was created")
	}
	// A dangling link as the directory: nothing to read, nowhere to make it.
	if _, _, err := LoadOrCreateCA(filepath.Join(link, "ca.pem"), "c", time.Now()); err == nil || !strings.Contains(err.Error(), "directory") {
		t.Errorf("a CA under a dangling link = %v", err)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestSpoolRefusals(t *testing.T) {
	t.Parallel()
	if err := (Spool{Dir: filepath.Join(t.TempDir(), "absent")}).Put(Exchange{ID: "x"}); err == nil {
		t.Error("spooled into a missing directory")
	}
	// JSON times stop at year 9999: such an exchange is refused, not spooled.
	unencodable := Spool{Dir: t.TempDir()}
	if err := unencodable.Put(Exchange{ID: "x", StartedAt: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)}); err == nil {
		t.Error("spooled an exchange JSON cannot hold")
	}
	if entries, _ := os.ReadDir(unencodable.Dir); len(entries) != 0 {
		t.Errorf("an unencodable exchange left %d files", len(entries))
	}
	s := Spool{Dir: t.TempDir()}
	at := time.Unix(1700000000, 0)
	// A directory where the exchange's file would go: the rename fails, and
	// nothing half-written is left behind.
	if err := os.Mkdir(filepath.Join(s.Dir, fmt.Sprintf("%020d-%s.json", at.UnixNano(), "x")), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(Exchange{ID: "x", StartedAt: at}); err == nil {
		t.Error("spooled over a directory")
	}
	if entries, _ := os.ReadDir(s.Dir); len(entries) != 1 {
		t.Errorf("left %d entries, want only the directory", len(entries))
	}
	if err := s.Put(Exchange{ID: "y", StartedAt: at}); err != nil {
		t.Fatal(err)
	}
	if n, err := s.Drain(failingWriter{}, 5); err == nil || n != 0 {
		t.Errorf("a drain into a failing writer = %d, %v", n, err)
	}
	var out bytes.Buffer
	if n, _ := s.Drain(&out, 5); n != 1 {
		t.Errorf("the exchange a failed drain kept = %d", n)
	}
}
