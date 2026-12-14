package h2transport

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestClientTLSLoadsClientCertificateAndCA(t *testing.T) {
	certPEM, keyPEM := testKeyPair(t)
	certPath := filepath.Join(t.TempDir(), "client.pem")
	keyPath := filepath.Join(t.TempDir(), "client.key")
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	writeFile(t, certPath, certPEM)
	writeFile(t, keyPath, keyPEM)
	writeFile(t, caPath, certPEM)

	cfg, err := ClientTLS(true, certPath, keyPath, caPath)
	if err != nil {
		t.Fatalf("ClientTLS: %v", err)
	}
	if !cfg.InsecureSkipVerify || len(cfg.Certificates) != 1 || cfg.RootCAs == nil {
		t.Fatalf("TLS config = %+v", cfg)
	}
	if cfg, err := ClientTLS(false, "", "", ""); err != nil || cfg.InsecureSkipVerify || len(cfg.Certificates) != 0 || cfg.RootCAs != nil {
		t.Errorf("default TLS config = %+v, %v", cfg, err)
	}
}

func TestClientTLSRefusesBadFiles(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.pem")
	writeFile(t, bad, []byte("not PEM"))
	goodCert, goodKey := testKeyPair(t)
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	writeFile(t, certPath, goodCert)
	writeFile(t, keyPath, goodKey)
	caEmpty := filepath.Join(dir, "empty-ca.pem")
	writeFile(t, caEmpty, nil)

	for name, call := range map[string]func() error{
		"missing client key":  func() error { _, err := ClientTLS(false, certPath, filepath.Join(dir, "missing.key"), ""); return err },
		"invalid certificate": func() error { _, err := ClientTLS(false, bad, bad, ""); return err },
		"missing CA":          func() error { _, err := ClientTLS(false, "", "", filepath.Join(dir, "missing-ca.pem")); return err },
		"empty CA":            func() error { _, err := ClientTLS(false, "", "", caEmpty); return err },
	} {
		t.Run(name, func(t *testing.T) {
			if err := call(); err == nil {
				t.Fatal("ClientTLS returned nil error")
			}
		})
	}
}

func TestTunnelDialerDirectAndHTTPConnect(t *testing.T) {
	t.Run("direct", func(t *testing.T) {
		listener := listen(t)
		go func() {
			conn, err := listener.Accept()
			if err == nil {
				_, _ = io.WriteString(conn, "direct")
				_ = conn.Close()
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		conn, err := TunnelDialer(nil, "http")(ctx, "tcp", listener.Addr().String())
		if err != nil {
			t.Fatalf("TunnelDialer: %v", err)
		}
		defer conn.Close()
		got := make([]byte, len("direct"))
		if _, err := io.ReadFull(conn, got); err != nil || string(got) != "direct" {
			t.Fatalf("read = %q, %v", got, err)
		}
	})

	t.Run("CONNECT and buffered bytes with proxy credentials", func(t *testing.T) {
		listener := listen(t)
		defer listener.Close()
		seen := make(chan *http.Request, 1)
		go func() {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			br := bufio.NewReader(conn)
			req, err := http.ReadRequest(br)
			if err != nil {
				return
			}
			seen <- req
			_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\nTUNNEL")
		}()
		proxy, _ := url.Parse("http://user:pass@" + listener.Addr().String())
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		conn, err := TunnelDialer(http.ProxyURL(proxy), "https")(ctx, "tcp", "api.example.test:443")
		if err != nil {
			t.Fatalf("TunnelDialer: %v", err)
		}
		defer conn.Close()
		got := make([]byte, len("TUNNEL"))
		if _, err := io.ReadFull(conn, got); err != nil || string(got) != "TUNNEL" {
			t.Fatalf("tunnel read = %q, %v", got, err)
		}
		req := <-seen
		if req.Method != http.MethodConnect || req.Host != "api.example.test:443" || req.Header.Get("Proxy-Authorization") != "Basic dXNlcjpwYXNz" || req.Header.Get("Authorization") != "" {
			t.Errorf("CONNECT request = %+v", req)
		}
	})
}

func TestTunnelDialerRefusesInvalidProxyAndResponses(t *testing.T) {
	proxyError := func(*http.Request) (*url.URL, error) { return nil, fmt.Errorf("proxy lookup failed") }
	if _, err := TunnelDialer(proxyError, "http")(context.Background(), "tcp", "example.test:80"); err == nil || !strings.Contains(err.Error(), "proxy lookup failed") {
		t.Errorf("proxy selection error = %v", err)
	}
	badScheme, _ := url.Parse("ftp://127.0.0.1:21")
	if _, err := TunnelDialer(http.ProxyURL(badScheme), "http")(context.Background(), "tcp", "example.test:80"); err == nil {
		t.Error("unsupported proxy scheme was accepted")
	}
	noHost, _ := url.Parse("http:")
	if _, err := ProxyAddr(noHost); err == nil {
		t.Error("proxy without host was accepted")
	}

	refuse := proxyResponder(t, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := TunnelDialer(http.ProxyURL(refuse), "http")(ctx, "tcp", "example.test:80"); err == nil || !strings.Contains(err.Error(), "403 Forbidden") {
		t.Errorf("CONNECT refusal = %v", err)
	}

	malformed := proxyResponder(t, "not an HTTP response\r\n\r\n")
	if _, err := TunnelDialer(http.ProxyURL(malformed), "http")(ctx, "tcp", "example.test:80"); err == nil {
		t.Error("malformed CONNECT response was accepted")
	}

	closed := listen(t)
	addr := closed.Addr().String()
	_ = closed.Close()
	u, _ := url.Parse("http://" + addr)
	if _, err := TunnelDialer(http.ProxyURL(u), "http")(ctx, "tcp", "example.test:80"); err == nil {
		t.Error("unreachable proxy was accepted")
	}
}

func TestTunnelDialerHTTPSProxyHandshakeFailure(t *testing.T) {
	plain := listen(t)
	defer plain.Close()
	go func() {
		conn, err := plain.Accept()
		if err == nil {
			defer conn.Close()
			_, _ = io.WriteString(conn, "not TLS")
		}
	}()
	u, _ := url.Parse("https://" + plain.Addr().String())
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := TunnelDialer(http.ProxyURL(u), "https")(ctx, "tcp", "example.test:443"); err == nil || !strings.Contains(err.Error(), "TLS to proxy") {
		t.Errorf("HTTPS proxy handshake = %v", err)
	}
}

func TestTunnelDialerHTTPSProxyConnect(t *testing.T) {
	certPEM, keyPEM := testKeyPair(t)
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	seen := make(chan *http.Request, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		seen <- req
		_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\nTUNNEL")
	}()
	proxyURL, _ := url.Parse("https://" + listener.Addr().String())
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	tunnel := tunnelDialer(http.ProxyURL(proxyURL), "https", func(host string) *tls.Config {
		return &tls.Config{ServerName: host, NextProtos: []string{"http/1.1"}, InsecureSkipVerify: true} //nolint:gosec // the test proxy uses a generated self-signed certificate
	})
	conn, err := tunnel(ctx, "tcp", "target.example.test:443")
	if err != nil {
		t.Fatalf("TunnelDialer: %v", err)
	}
	defer conn.Close()
	got := make([]byte, len("TUNNEL"))
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "TUNNEL" {
		t.Fatalf("tunnel = %q, %v", got, err)
	}
	req := <-seen
	if req.Method != http.MethodConnect || req.Host != "target.example.test:443" {
		t.Fatalf("CONNECT request = %+v", req)
	}
}

func TestTunnelDialerCancelWhileReadingProxyResponse(t *testing.T) {
	listener := listen(t)
	requestRead := make(chan struct{})
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = http.ReadRequest(bufio.NewReader(conn))
		close(requestRead)
		var one [1]byte
		_, _ = conn.Read(one[:])
	}()
	proxyURL, _ := url.Parse("http://" + listener.Addr().String())
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() {
		_, err := TunnelDialer(http.ProxyURL(proxyURL), "https")(ctx, "tcp", "target.example.test:443")
		result <- err
	}()
	select {
	case <-requestRead:
	case <-time.After(time.Second):
		t.Fatal("proxy did not receive CONNECT")
	}
	cancel()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("cancelled CONNECT unexpectedly succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("cancel did not close the proxy connection")
	}
}

func TestProxyAddrPorts(t *testing.T) {
	for input, want := range map[string]string{
		"http://proxy.test":      "proxy.test:80",
		"https://proxy.test":     "proxy.test:443",
		"http://proxy.test:8080": "proxy.test:8080",
	} {
		u, _ := url.Parse(input)
		if got, err := ProxyAddr(u); err != nil || got != want {
			t.Errorf("ProxyAddr(%q) = %q, %v; want %q", input, got, err, want)
		}
	}
	if _, err := ProxyAddr(&url.URL{Scheme: "ftp", Host: "proxy.test"}); err == nil {
		t.Error("unknown proxy scheme accepted")
	}
	badURL := &url.URL{Scheme: "http", Host: ":8080"}
	if _, err := TunnelDialer(func(*http.Request) (*url.URL, error) { return badURL, nil }, "http")(context.Background(), "tcp", "target.test:80"); err == nil {
		t.Error("proxy with no hostname accepted")
	}
}

func TestBufferedConnReadsBufferedDataFirst(t *testing.T) {
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	br := bufio.NewReader(strings.NewReader("buffered"))
	conn := &BufferedConn{Conn: left, reader: br}
	got := make([]byte, len("buffered"))
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "buffered" {
		t.Fatalf("Read = %q, %v", got, err)
	}
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	return listener
}

func proxyResponder(t *testing.T, response string) *url.URL {
	t.Helper()
	listener := listen(t)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			defer conn.Close()
			br := bufio.NewReader(conn)
			_, _ = http.ReadRequest(br)
			_, _ = io.WriteString(conn, response)
		}
	}()
	u, _ := url.Parse("http://" + listener.Addr().String())
	return u
}

func testKeyPair(t *testing.T) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "client.test"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func writeFile(t *testing.T, name string, data []byte) {
	t.Helper()
	if err := os.WriteFile(name, data, 0o600); err != nil {
		t.Fatal(err)
	}
}
