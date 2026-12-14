package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"

	"tester-harness/internal/attest"
)

// pemType is the block type of a PKCS#8 private key. No custom PEM headers:
// PKCS#8 carries its own version, and OpenSSL refuses headers it does not
// know, so the file stays readable by `openssl pkey`.
const pemType = "PRIVATE KEY"

// modeChecks is false where file mode bits do not describe who can read a
// file (Windows ACLs), so permission checks would be meaningless.
var modeChecks = runtime.GOOS != "windows"

// publicKey is how a public key is printed for enrolment.
type publicKey struct {
	Alg       string `json:"alg"`
	PublicKey string `json:"public_key"`
	KeyID     string `json:"key_id"`
}

func describe(pub ed25519.PublicKey) publicKey {
	return publicKey{Alg: "ed25519", PublicKey: base64.StdEncoding.EncodeToString(pub), KeyID: attest.KeyID(pub)}
}

// writeKey writes priv to a new file at path, readable only by its owner. It
// refuses to replace an existing file and to write into a directory others
// can write to, where the key could be swapped or linked away.
func writeKey(path string, priv ed25519.PrivateKey) (err error) {
	if err := checkKeyDir(filepath.Dir(path)); err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return fmt.Errorf("encode key: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("%s already exists; refusing to overwrite a key", path)
	}
	if err != nil {
		return err
	}
	defer func() {
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			_ = os.Remove(path)
		}
	}()
	return pem.Encode(f, &pem.Block{Type: pemType, Bytes: der})
}

func checkKeyDir(dir string) error {
	info, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	if modeChecks && info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("directory %s is writable by group or others (mode %04o); keep the key where only you can write", dir, info.Mode().Perm())
	}
	return nil
}

// loadKey reads a private key written by writeKey. Like ssh, it refuses a key
// file that group or others can access.
func loadKey(path string) (ed25519.PrivateKey, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if modeChecks && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s is accessible by group or others (mode %04o); run chmod 600 on it", path, info.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != pemType || len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("%s is not a single PEM %q block", path, pemType)
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	priv, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s holds a %T, not an Ed25519 key", path, key)
	}
	return priv, nil
}

func publicOf(priv ed25519.PrivateKey) ed25519.PublicKey {
	// ed25519.PrivateKey.Public always returns an ed25519.PublicKey.
	return priv.Public().(ed25519.PublicKey)
}
