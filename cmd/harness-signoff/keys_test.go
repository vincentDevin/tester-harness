package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tester-harness/internal/attest"
)

func TestKeygenAndEnrolProof(t *testing.T) {
	keyPath, pub := newKey(t)
	if info, err := os.Stat(keyPath); err != nil || (modeChecks && info.Mode().Perm() != 0o600) {
		t.Fatalf("key file = %v, %v; want mode 0600", info, err)
	}
	if pub.Alg != "ed25519" || pub.KeyID == "" {
		t.Fatalf("public key = %+v", pub)
	}
	if r := runCLI("", "pubkey", "-key", keyPath); r.code != exitOK || !strings.Contains(r.stdout, pub.KeyID) {
		t.Errorf("pubkey = %d %q %q", r.code, r.stdout, r.stderr)
	}

	// enrol-proof is the enrolment request body; its proof verifies under the key.
	r := runCLI("", "enrol-proof", "-key", keyPath, "-operator", "alice", "-label", "laptop")
	if r.code != exitOK {
		t.Fatalf("enrol-proof = %d: %s", r.code, r.stderr)
	}
	var body enrolRequest
	if err := json.Unmarshal([]byte(r.stdout), &body); err != nil || body.PublicKey != pub.PublicKey || body.Label != "laptop" {
		t.Fatalf("enrol body = %+v, %v", body, err)
	}
	v, err := attest.Verify(body.Proof, resolver(pub))
	if err != nil {
		t.Fatalf("proof does not verify: %v", err)
	}
	var subj map[string]string
	_ = json.Unmarshal(v[0].Statement.Subject, &subj)
	if s := v[0].Statement; s.Kind != "enrol" || s.Operator != "alice" || subj["key_id"] != pub.KeyID || subj["operator"] != "alice" {
		t.Errorf("enrol statement = %+v, subject %v", s, subj)
	}
}

func TestKeyFileRefusals(t *testing.T) {
	keyPath, _ := newKey(t)
	before, _ := os.ReadFile(keyPath)
	if r := runCLI("", "keygen", "-out", keyPath); r.code != exitUsage || !strings.Contains(r.stderr, "already exists") {
		t.Errorf("keygen over an existing key = %d %s", r.code, r.stderr)
	}
	if after, _ := os.ReadFile(keyPath); !bytes.Equal(before, after) {
		t.Error("keygen changed an existing key file")
	}
	if r := runCLI("", "keygen", "-out", filepath.Join(t.TempDir(), "no", "such", "dir", "k")); r.code != exitUsage {
		t.Errorf("keygen into a missing directory = %d", r.code)
	}

	dir := t.TempDir()
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecDER, _ := x509.MarshalPKCS8PrivateKey(ec)
	for name, path := range map[string]string{
		"not PEM":        write("junk", []byte("not a key")),
		"wrong PEM type": write("cert", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1}})),
		"bad PKCS#8":     write("bad", pem.EncodeToMemory(&pem.Block{Type: pemType, Bytes: []byte{1, 2, 3}})),
		"not Ed25519":    write("ec", pem.EncodeToMemory(&pem.Block{Type: pemType, Bytes: ecDER})),
		"trailing data":  write("two", append(append([]byte{}, before...), before...)),
		"missing":        filepath.Join(dir, "missing"),
	} {
		if r := runCLI("", "pubkey", "-key", path); r.code != exitUsage || r.stdout != "" {
			t.Errorf("%s: pubkey = %d %q", name, r.code, r.stdout)
		}
	}
}

func TestPermissionRefusals(t *testing.T) {
	if !modeChecks {
		t.Skip("file mode bits do not describe access on this platform")
	}
	keyPath, _ := newKey(t)
	if err := os.Chmod(keyPath, 0o640); err != nil {
		t.Fatal(err)
	}
	if r := runCLI("", "pubkey", "-key", keyPath); r.code != exitUsage || !strings.Contains(r.stderr, "chmod 600") {
		t.Errorf("group-readable key = %d %s", r.code, r.stderr)
	}

	open := t.TempDir()
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(open, "op.key")
	if r := runCLI("", "keygen", "-out", path); r.code != exitUsage || !strings.Contains(r.stderr, "writable by group or others") {
		t.Errorf("keygen into a world-writable directory = %d %s", r.code, r.stderr)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("a refused keygen left a key file behind")
	}
}
