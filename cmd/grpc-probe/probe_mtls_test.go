package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A gRPC target that requires mutual TLS is detected with the client's
// certificate, verified against the CA given; without the certificate the
// probe reports why it got no answer.
func TestProbeMutualTLS(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	certPath, keyPath, clientCA := clientCertFiles(t, dir)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(grpcFingerprint))
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientCA}
	srv.StartTLS()
	defer srv.Close()
	caPath := writeFile(t, dir, "ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	target := strings.TrimPrefix(srv.URL, "https://")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	res := run(ctx, options{target: target, cert: certPath, key: keyPath, cacert: caPath, timeout: 5 * time.Second})
	if !res.GRPC || !res.TLSH2 || res.Error != "" {
		t.Errorf("with the client certificate = %+v", res)
	}
	if res := run(ctx, options{target: target, cacert: caPath, timeout: 5 * time.Second}); res.GRPC || res.Error == "" {
		t.Errorf("without it = %+v", res)
	}
	if res := run(ctx, options{target: target, cert: certPath, timeout: 5 * time.Second}); res.Error == "" || !strings.Contains(res.Error, "client certificate") {
		t.Errorf("a certificate without its key = %+v", res)
	}
}

// clientCertFiles writes a self-signed client certificate and its key to
// dir, and returns their paths and the pool that trusts the certificate.
func clientCertFiles(t *testing.T, dir string) (certPath, keyPath string, pool *x509.CertPool) {
	t.Helper()
	cert, key := newClientCert(t)
	pool = x509.NewCertPool()
	pool.AddCert(cert)
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return writeFile(t, dir, "client.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})),
		writeFile(t, dir, "client.key", pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})), pool
}

// newClientCert is a self-signed certificate for client authentication.
func newClientCert(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "operator"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}
