// Package capture records the HTTP exchanges an engagement's tools make with
// their targets. A proxy in the engagement's egress gateway (package mitm)
// forwards plain HTTP and intercepts HTTPS with certificates minted by a
// per-install CA the sandbox trusts; a client that refuses them has its host
// tunnelled untouched from then on. The proxy reaches only what the
// engagement's scope allows.
//
// This package is what the harness and the gateway share: the CA, the
// exchange record, the scope check and the spool. The harness never links the
// proxy itself.
package capture

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// CA is the certificate authority the proxy mints leaf certificates with.
// Sandboxes trust its certificate; its key stays with the harness and the
// gateway it is given to.
type CA struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	certPEM []byte
	// leafKey signs every leaf: minting stays cheap.
	leafKey *ecdsa.PrivateKey

	mu     sync.Mutex
	leaves map[string]*tls.Certificate
}

// NewCA generates a CA named name.
func NewCA(name string, now time.Time) (*CA, error) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // crypto/rand never fails
	tmpl := &x509.Certificate{
		SerialNumber: serial(), Subject: pkix.Name{CommonName: name, Organization: []string{"tester-harness capture"}},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(10, 0, 0),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true, MaxPathLenZero: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("capture: create the CA certificate: %w", err)
	}
	return newCA(der, key)
}

func newCA(der []byte, key *ecdsa.PrivateKey) (*CA, error) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("capture: the CA certificate: %w", err)
	}
	if !cert.IsCA {
		return nil, errors.New("capture: the certificate is not a CA's")
	}
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // crypto/rand never fails
	return &CA{cert: cert, key: key, leafKey: leafKey, leaves: map[string]*tls.Certificate{},
		certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}, nil
}

// LoadCA reads a CA's certificate and PKCS#8 key from PEM, in either order.
func LoadCA(data []byte) (*CA, error) {
	var der []byte
	var key *ecdsa.PrivateKey
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		switch block.Type {
		case "CERTIFICATE":
			der = block.Bytes
		case "PRIVATE KEY":
			parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("capture: the CA key: %w", err)
			}
			ec, ok := parsed.(*ecdsa.PrivateKey)
			if !ok {
				return nil, fmt.Errorf("capture: the CA key is a %T, not ECDSA", parsed)
			}
			key = ec
		}
	}
	if der == nil || key == nil {
		return nil, errors.New("capture: not a CA certificate and key")
	}
	ca, err := newCA(der, key)
	if err != nil {
		return nil, err
	}
	if !ca.cert.PublicKey.(*ecdsa.PublicKey).Equal(&key.PublicKey) {
		return nil, errors.New("capture: the key is not the certificate's")
	}
	return ca, nil
}

// PEM is the CA's certificate and private key, to keep with mode 0600.
func (ca *CA) PEM() []byte {
	der, _ := x509.MarshalPKCS8PrivateKey(ca.key) // a generated or parsed ECDSA key always encodes
	return append(append([]byte{}, ca.certPEM...), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})...)
}

// CertPEM is the CA's certificate alone: what a sandbox trusts.
func (ca *CA) CertPEM() []byte { return append([]byte{}, ca.certPEM...) }

// LoadOrCreateCA returns the CA kept at path, generating one there (mode
// 0600) on first use. A file that holds no CA is an error and is never
// replaced: sandboxes trust the CA it holds.
func LoadOrCreateCA(path, name string, now time.Time) (ca *CA, created bool, err error) {
	if ca, err = readCA(path); !errors.Is(err, fs.ErrNotExist) {
		return ca, false, err
	}
	if ca, err = NewCA(name, now); err != nil {
		return nil, false, err
	}
	out := ca.PEM()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, false, fmt.Errorf("capture: the CA's directory: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		// Another process created it first; use theirs. A dangling link
		// here fails the read rather than starting this round again.
		ca, err = readCA(path)
		return ca, false, err
	}
	if err != nil {
		return nil, false, fmt.Errorf("capture: create the CA: %w", err)
	}
	_, werr := f.Write(out)
	if err := errors.Join(werr, f.Close()); err != nil {
		_ = os.Remove(path)
		return nil, false, fmt.Errorf("capture: write the CA: %w", err)
	}
	return ca, true, nil
}

func readCA(path string) (*CA, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("capture: read the CA: %w", err)
	}
	return LoadCA(data)
}

// Leaf returns a certificate for host, signed by the CA and minted once.
func (ca *CA) Leaf(host string) (*tls.Certificate, error) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	if c, ok := ca.leaves[host]; ok {
		return c, nil
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial(), Subject: pkix.Name{CommonName: host},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(0, 0, 30),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &ca.leafKey.PublicKey, ca.key)
	if err != nil {
		return nil, fmt.Errorf("capture: mint a certificate for %s: %w", host, err)
	}
	c := &tls.Certificate{Certificate: [][]byte{der, ca.cert.Raw}, PrivateKey: ca.leafKey}
	ca.leaves[host] = c
	return c, nil
}

func serial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127)) // crypto/rand never fails
	return n
}
