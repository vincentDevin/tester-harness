package egress

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParseChain(t *testing.T) {
	if c, err := Parse(""); err != nil || c.Enabled() || c.String() != "" {
		t.Errorf("empty chain = %+v, %v", c, err)
	}
	c, err := Parse(" http://user:secret@proxy-a.example:8080 , https://proxy-b.example ")
	if err != nil || !c.Enabled() || len(c.hops) != 2 {
		t.Fatalf("Parse valid chain = %+v, %v", c, err)
	}
	if c.Raw() != "http://user:secret@proxy-a.example:8080,https://proxy-b.example" {
		t.Errorf("Raw = %q", c.Raw())
	}
	if strings.Contains(c.String(), "secret") || !strings.Contains(c.String(), "user:REDACTED@proxy-a.example:8080") ||
		!strings.Contains(c.String(), "https://proxy-b.example") {
		t.Errorf("String leaked credentials or lost hops: %q", c.String())
	}
	if hosts := c.Hostnames(); len(hosts) != 2 || hosts[0] != "proxy-a.example" || hosts[1] != "proxy-b.example" {
		t.Errorf("Hostnames = %v", hosts)
	}
	if hosts := (Chain{}).Hostnames(); len(hosts) != 0 {
		t.Errorf("empty Hostnames = %v", hosts)
	}
	for name, raw := range map[string]string{
		"unsupported scheme": "socks5://p.example:1080",
		"missing host":       "http://",
		"path":               "http://p.example/path",
		"query":              "http://p.example/?x=1",
		"fragment":           "http://p.example/#frag",
		"bad port":           "http://p.example:99999",
		"non-numeric port":   "http://p.example:abc",
		"opaque":             "http:p.example",
		"too many hops":      strings.Repeat("http://p.example,", 8) + "http://p.example",
		"invalid url":        "http://[::1",
	} {
		if _, err := Parse(raw); err == nil {
			t.Errorf("%s: accepted %q", name, raw)
		}
	}
}

func TestParseEnv(t *testing.T) {
	t.Setenv(EnvChain, "http://u:p@proxy.example:3128,http://proxy2.example")
	c, err := ParseEnv()
	if err != nil || !c.Enabled() || c.Raw() != "http://u:p@proxy.example:3128,http://proxy2.example" {
		t.Fatalf("ParseEnv = %+v, %v", c, err)
	}
	t.Setenv(EnvChain, "ftp://proxy.example")
	if _, err := ParseEnv(); err == nil || !strings.Contains(err.Error(), EnvChain) {
		t.Errorf("bad ParseEnv = %v", err)
	}
}

// echoServer echoes bytes over TCP.
func echoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().String()
}

// connectProxy is a tiny CONNECT-only test proxy. It records the target and
// forwards to next(target), dialling target itself when next is nil.
type connectProxy struct {
	addr   string
	status string
	user   string
	pass   string
	// extra is written after the CONNECT response headers (buffering test).
	extra string
	mu    sync.Mutex
	seen  []string
	auths []string
}

func startConnectProxy(t *testing.T, next func(string) string, user, pass string) *connectProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	p := &connectProxy{addr: ln.Addr().String(), status: "200 Connection Established", user: user, pass: pass}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go p.handle(c, next)
		}
	}()
	return p
}

func (p *connectProxy) handle(c net.Conn, next func(string) string) {
	defer c.Close()
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil || req.Method != http.MethodConnect {
		_, _ = io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
		return
	}
	p.mu.Lock()
	p.seen = append(p.seen, req.Host)
	p.auths = append(p.auths, req.Header.Get("Proxy-Authorization"))
	p.mu.Unlock()
	if p.user != "" {
		want := "Basic " + base64.StdEncoding.EncodeToString([]byte(p.user+":"+p.pass))
		if req.Header.Get("Proxy-Authorization") != want {
			_, _ = io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
			return
		}
	}
	if req.Host == "raw.example:1" {
		_, _ = io.WriteString(c, "HTTP/1.1 "+p.status+"\r\n\r\n"+p.extra)
		return
	}
	target := req.Host
	if next != nil {
		target = next(target)
	}
	up, err := net.DialTimeout("tcp", target, 2*time.Second)
	if err != nil {
		_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		return
	}
	defer up.Close()
	_, _ = io.WriteString(c, "HTTP/1.1 "+p.status+"\r\n\r\n"+p.extra)
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, br); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, up); done <- struct{}{} }()
	<-done
}

func TestDialDirectAndChain(t *testing.T) {
	echo := echoServer(t)
	var c Chain
	conn, err := c.DialContext(context.Background(), "tcp", echo, &net.Dialer{Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("direct dial: %v", err)
	}
	_, _ = conn.Write([]byte("ping"))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "ping" {
		t.Errorf("direct echo = %q, %v", buf, err)
	}
	_ = conn.Close()

	p2 := startConnectProxy(t, nil, "", "")
	p2addr := p2.addr
	p1 := startConnectProxy(t, func(string) string { return p2addr }, "alice", "s3cret")
	chain, err := Parse("http://alice:s3cret@" + p1.addr + ",http://" + p2.addr)
	if err != nil {
		t.Fatal(err)
	}
	conn, err = chain.DialContext(context.Background(), "tcp", echo, &net.Dialer{Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("chain dial: %v", err)
	}
	_, _ = conn.Write([]byte("chain"))
	chainBuf := make([]byte, 5)
	if _, err := io.ReadFull(conn, chainBuf); err != nil || string(chainBuf) != "chain" {
		t.Errorf("chained echo = %q, %v", chainBuf, err)
	}
	_ = conn.Close()
	p1.mu.Lock()
	auth := p1.auths[0]
	p1Seen := append([]string{}, p1.seen...)
	p1.mu.Unlock()
	if len(p1Seen) != 1 || p1Seen[0] != p2.addr {
		t.Errorf("proxy 1 CONNECT targets = %v, want %s", p1Seen, p2.addr)
	}
	if auth != "Basic "+base64.StdEncoding.EncodeToString([]byte("alice:s3cret")) {
		t.Errorf("proxy 1 auth = %q", auth)
	}
	p2.mu.Lock()
	p2Seen := append([]string{}, p2.seen...)
	p2.mu.Unlock()
	if len(p2Seen) != 1 || p2Seen[0] != echo {
		t.Errorf("proxy 2 CONNECT targets = %v, want %s", p2Seen, echo)
	}
	// nil base is accepted.
	conn2, err := chain.DialContext(context.Background(), "tcp", echo, nil)
	if err != nil {
		t.Fatalf("chain dial nil base: %v", err)
	}
	_ = conn2.Close()
}

func TestDialChainErrorsAndBuffering(t *testing.T) {
	p := startConnectProxy(t, nil, "u", "p")
	// Wrong credentials -> 407.
	bad, _ := Parse("http://u:wrong@" + p.addr)
	if _, err := bad.DialContext(context.Background(), "tcp", "raw.example:1", &net.Dialer{Timeout: time.Second}); err == nil || !strings.Contains(err.Error(), "407") {
		t.Errorf("bad auth = %v", err)
	}
	// Connection refused to first hop.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	closedAddr := ln.Addr().String()
	_ = ln.Close()
	if _, err := (mustChain(t, "http://"+closedAddr)).DialContext(context.Background(), "tcp", "raw.example:1", &net.Dialer{Timeout: time.Second}); err == nil {
		t.Error("closed proxy dial succeeded")
	}
	// A 502 refusal during the final CONNECT.
	if _, err := (mustChain(t, "http://"+p.addr)).DialContext(context.Background(), "tcp", "198.51.100.1:9", &net.Dialer{Timeout: time.Second}); err == nil {
		t.Error("unreachable target through proxy succeeded")
	}
	// Canceled context fails fast.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := (mustChain(t, "http://"+p.addr)).DialContext(ctx, "tcp", "raw.example:1", &net.Dialer{Timeout: time.Second}); err == nil {
		t.Error("canceled context dial succeeded")
	}
	// Buffered bytes after the CONNECT response survive.
	bufProxy := startConnectProxy(t, nil, "", "")
	bufProxy.extra = "hello"
	conn, err := (mustChain(t, "http://"+bufProxy.addr)).DialContext(context.Background(), "tcp", "raw.example:1", &net.Dialer{Timeout: time.Second})
	if err != nil {
		t.Fatalf("raw CONNECT: %v", err)
	}
	data, _ := io.ReadAll(conn)
	_ = conn.Close()
	if string(data) != "hello" {
		t.Errorf("buffered bytes = %q, want hello", data)
	}
	// A proxy that closes before answering yields a read error.
	ln2, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() {
		c, err := ln2.Accept()
		if err == nil {
			_ = c.Close()
		}
	}()
	t.Cleanup(func() { _ = ln2.Close() })
	if _, err := (mustChain(t, "http://"+ln2.Addr().String())).DialContext(context.Background(), "tcp", "raw.example:1", &net.Dialer{Timeout: time.Second}); err == nil {
		t.Error("proxy closing immediately succeeded")
	}
}

func mustChain(t *testing.T, raw string) Chain {
	t.Helper()
	c, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func testCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "proxy-test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, DNSNames: []string{"proxy.test"},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func TestDialThroughHTTPSProxy(t *testing.T) {
	echo := echoServer(t)
	cert := testCert(t)
	// Wrap the proxy listener in TLS on a new listener that forwards raw bytes
	// to the same test proxy via a TLS terminator.
	tlsLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tlsLn.Close() })
	go func() {
		for {
			c, err := tlsLn.Accept()
			if err != nil {
				return
			}
			// Reuse the proxy handler by proxying to the plain proxy would
			// need another CONNECT; instead run a minimal echo responder that
			// checks the TLS path only, then verify the chain reaches it.
			go func() {
				defer c.Close()
				br := bufio.NewReader(c)
				_, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
			}()
		}
	}()
	chain, err := Parse("https://" + tlsLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	// Without a trusted CA the TLS handshake fails.
	if _, err := chain.DialContext(context.Background(), "tcp", echo, &net.Dialer{Timeout: time.Second}); err == nil || !strings.Contains(err.Error(), "TLS to proxy") {
		t.Errorf("untrusted https proxy = %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert.Leaf)
	chain.tlsFor = func(string) *tls.Config {
		return &tls.Config{ServerName: "127.0.0.1", RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	conn, err := chain.DialContext(context.Background(), "tcp", echo, &net.Dialer{Timeout: time.Second})
	if err != nil {
		t.Fatalf("trusted https proxy: %v", err)
	}
	_ = conn.Close()
}

func TestProxyAddrAndPorts(t *testing.T) {
	for raw, want := range map[string]string{
		"http://proxy.example":        "proxy.example:80",
		"https://proxy.example":       "proxy.example:443",
		"http://proxy.example:8080":   "proxy.example:8080",
		"HTTPS://user@proxy.example/": "proxy.example:443",
	} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := ProxyAddr(u); got != want {
			t.Errorf("ProxyAddr(%q) = %q, want %q", raw, got, want)
		}
	}
	for _, p := range []string{"1", "65535"} {
		if n := parsePort(p); n < 1 || n > 65535 {
			t.Errorf("parsePort(%q) = %d", p, n)
		}
	}
	if parsePort("99999999") <= 65535 {
		t.Error("parsePort did not cap overflow")
	}
	if _, err := Parse("http://proxy.example/additional"); err == nil {
		t.Error("path accepted")
	}
}

func TestConnectErrorPaths(t *testing.T) {
	c1, c2 := net.Pipe()
	_ = c1.Close()
	if _, err := connect(context.Background(), c1, "198.51.100.1:80", nil); err == nil || !strings.Contains(err.Error(), "write CONNECT") {
		t.Errorf("closed pipe connect = %v", err)
	}
	_ = c2.Close()
	// A listener that writes a malformed CONNECT response.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err == nil {
			_, _ = io.WriteString(c, "not http\r\n")
			_ = c.Close()
		}
	}()
	chain := mustChain(t, "http://"+ln.Addr().String())
	if _, err := chain.DialContext(context.Background(), "tcp", "198.51.100.1:80", &net.Dialer{Timeout: time.Second}); err == nil {
		t.Error("malformed response accepted")
	}
	// A connection whose SetDeadline fails.
	dead := &failConn{Conn: c1}
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(time.Second))
	defer cancel()
	if _, err := connect(ctx, dead, "198.51.100.1:80", nil); err == nil || !strings.Contains(err.Error(), "deadline") {
		t.Errorf("SetDeadline error = %v", err)
	}
}

type failConn struct {
	net.Conn
}

func (f *failConn) SetDeadline(time.Time) error { return errors.New("no deadline") }

func TestDialChainHTTPSSecondHop(t *testing.T) {
	echo := echoServer(t)
	cert := testCert(t)
	pool := x509.NewCertPool()
	pool.AddCert(cert.Leaf)
	tlsCfg := &tls.Config{Certificates: []tls.Certificate{cert}}

	// TLS CONNECT proxy that dials the echo server.
	tlsLn, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tlsLn.Close() })
	go func() {
		for {
			c, err := tlsLn.Accept()
			if err != nil {
				return
			}
			go serveTLSConnect(c, echo)
		}
	}()
	// First hop forwards raw bytes to the TLS second hop.
	first := startRawForwarder(t, tlsLn.Addr().String())
	chain, err := Parse("http://" + first.addr + ",https://" + tlsLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	// Untrusted second hop fails.
	if _, err := chain.DialContext(context.Background(), "tcp", echo, &net.Dialer{Timeout: time.Second}); err == nil {
		t.Error("untrusted second https hop succeeded")
	}
	chain.tlsFor = func(name string) *tls.Config {
		if name != "127.0.0.1" {
			return &tls.Config{RootCAs: pool, ServerName: name}
		}
		return &tls.Config{RootCAs: pool, ServerName: name, MinVersion: tls.VersionTLS12}
	}
	conn, err := chain.DialContext(context.Background(), "tcp", echo, &net.Dialer{Timeout: time.Second})
	if err != nil {
		t.Fatalf("https second hop: %v", err)
	}
	_, _ = conn.Write([]byte("ok"))
	buf := make([]byte, 2)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "ok" {
		t.Errorf("echo via https hop = %q %v", buf, err)
	}
	_ = conn.Close()
}

func serveTLSConnect(c net.Conn, echo string) {
	defer c.Close()
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil || req.Method != http.MethodConnect {
		return
	}
	up, err := net.DialTimeout("tcp", echo, 2*time.Second)
	if err != nil {
		_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		return
	}
	defer up.Close()
	_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, br); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, up); done <- struct{}{} }()
	<-done
}

// startRawForwarder sends every CONNECT request's payload tunnel to dest.
func startRawForwarder(t *testing.T, dest string) *connectProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	p := &connectProxy{addr: ln.Addr().String(), status: "200 Connection Established"}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				p.mu.Lock()
				p.seen = append(p.seen, req.Host)
				p.mu.Unlock()
				up, err := net.DialTimeout("tcp", dest, 2*time.Second)
				if err != nil {
					return
				}
				defer up.Close()
				_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(up, br); done <- struct{}{} }()
				go func() { _, _ = io.Copy(c, up); done <- struct{}{} }()
				<-done
			}()
		}
	}()
	return p
}
