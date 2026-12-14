// Package instancekey keeps the harness instance's own Ed25519 key, which
// signs what the instance itself asserts about its audit log. A signature by
// it shows that this instance said so, and nothing about any operator.
package instancekey

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"tester-harness/internal/attest"
)

// DefaultFile is where the key is kept unless HARNESS_INSTANCE_KEY_FILE says
// otherwise.
const DefaultFile = "data/instance-key"

const pemType = "PRIVATE KEY"

// chmod is swapped by tests: root can always restrict a key it reads.
var chmod = os.Chmod

// Path is the configured key file.
func Path() string {
	if p := os.Getenv("HARNESS_INSTANCE_KEY_FILE"); p != "" {
		return p
	}
	return DefaultFile
}

// Key is the instance key.
type Key struct {
	Public ed25519.PublicKey
	// ID is attest.KeyID of Public.
	ID   string
	priv ed25519.PrivateKey
}

func newKey(priv ed25519.PrivateKey) *Key {
	// ed25519.PrivateKey.Public always returns an ed25519.PublicKey.
	pub := priv.Public().(ed25519.PublicKey)
	return &Key{Public: pub, ID: attest.KeyID(pub), priv: priv}
}

// Read returns the key kept at path. A missing file is an error that matches
// fs.ErrNotExist.
func Read(path string) (*Key, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read instance key %s: %w", path, err)
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != pemType {
		return nil, fmt.Errorf("instance key %s: not a PEM private key", path)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("instance key %s: %w", path, err)
	}
	priv, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("instance key %s: a %T, not an Ed25519 key", path, parsed)
	}
	return newKey(priv), nil
}

// Load returns the key kept at path, generating one there on first start. The
// file is PKCS#8 PEM with mode 0600. A file that exists but holds no usable key
// is an error and is never replaced: a new key would silently start a new
// series of signed checkpoints.
func Load(path string) (key *Key, generated bool, err error) {
	key, err = Read(path)
	if !errors.Is(err, fs.ErrNotExist) {
		if err == nil {
			if err := chmod(path, 0o600); err != nil {
				return nil, false, fmt.Errorf("restrict instance key %s: %w", path, err)
			}
		}
		return key, false, err
	}
	key, err = create(path)
	if errors.Is(err, fs.ErrExist) {
		// Another process created it first: use theirs.
		key, err = Read(path)
		return key, false, err
	}
	return key, err == nil, err
}

// create writes a new key to path, failing with fs.ErrExist if one is there.
func create(path string) (*Key, error) {
	seed := make([]byte, ed25519.SeedSize)
	_, _ = rand.Read(seed) // crypto/rand.Read never fails
	priv := ed25519.NewKeyFromSeed(seed)
	der, _ := x509.MarshalPKCS8PrivateKey(priv) // an Ed25519 key always encodes
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create instance key directory: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, fmt.Errorf("create instance key %s: %w", path, err)
	}
	_, werr := f.Write(pem.EncodeToMemory(&pem.Block{Type: pemType, Bytes: der}))
	if err := errors.Join(werr, f.Sync(), f.Close()); err != nil {
		_ = os.Remove(path)
		return nil, fmt.Errorf("write instance key %s: %w", path, err)
	}
	return newKey(priv), nil
}

// DeriveKey returns a 32-byte key for local at-rest encryption derived from
// the instance private key. purpose must be a fixed label per use so two
// purposes never share a key.
func (k *Key) DeriveKey(purpose string) []byte {
	mac := hmac.New(sha256.New, []byte(k.priv.Seed()))
	_, _ = mac.Write([]byte(purpose))
	return mac.Sum(nil)
}

// Sign signs an instance statement of kind about subject, issued at at.
func (k *Key) Sign(kind string, subject any, at time.Time) (attest.Envelope, error) {
	return attest.SignInstance(k.priv, kind, subject, at)
}
