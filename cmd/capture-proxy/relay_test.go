package main

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"tester-harness/internal/egress"
)

// relayTestProxy is a minimal CONNECT proxy used to prove the relay tunnels
// through the operator chain.
type relayTestProxy struct {
	addr string
	seen chan string
}

func startRelayTestProxy(t *testing.T) *relayTestProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	p := &relayTestProxy{addr: ln.Addr().String(), seen: make(chan string, 10)}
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
				p.seen <- req.Host
				up, err := net.DialTimeout("tcp", req.Host, 2*time.Second)
				if err != nil {
					_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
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

func TestRelayForwardsHTTPThroughChain(t *testing.T) {
	var gotPath string
	var mu sync.Mutex
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotPath = r.URL.Path
		mu.Unlock()
		_, _ = io.WriteString(w, "hello via relay")
	}))
	defer target.Close()
	proxy := startRelayTestProxy(t)
	chain, err := egress.Parse("http://" + proxy.addr)
	if err != nil {
		t.Fatal(err)
	}
	relay := httptest.NewServer(relayHandler(chain))
	defer relay.Close()
	relayURL, _ := url.Parse(relay.URL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(relayURL)}}
	resp, err := client.Get(target.URL + "/through")
	if err != nil {
		t.Fatalf("GET via relay: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "hello via relay" {
		t.Fatalf("response = %d %q", resp.StatusCode, body)
	}
	mu.Lock()
	path := gotPath
	mu.Unlock()
	if path != "/through" {
		t.Errorf("target path = %q", path)
	}
	select {
	case host := <-proxy.seen:
		if !strings.HasPrefix(host, "127.0.0.1:") {
			t.Errorf("chain CONNECT host = %q", host)
		}
	default:
		t.Error("operator proxy chain was not used")
	}
}

func TestRelayConnectTunnelsBytes(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = echo.Close() })
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	proxy := startRelayTestProxy(t)
	chain, err := egress.Parse("http://" + proxy.addr)
	if err != nil {
		t.Fatal(err)
	}
	relay := httptest.NewServer(relayHandler(chain))
	defer relay.Close()
	relayHost := strings.TrimPrefix(relay.URL, "http://")
	conn, err := net.DialTimeout("tcp", relayHost, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "CONNECT "+echo.Addr().String()+" HTTP/1.1\r\nHost: "+echo.Addr().String()+"\r\n\r\n")
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("CONNECT response = %v, %v", resp, err)
	}
	_ = resp.Body.Close()
	_, _ = conn.Write([]byte("ping"))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "ping" {
		t.Errorf("tunnel echo = %q, %v", buf, err)
	}
}

func TestRelayRefusals(t *testing.T) {
	// Non-proxy request.
	relay := httptest.NewServer(relayHandler(egress.Chain{}))
	defer relay.Close()
	resp, err := http.Get(relay.URL + "/direct")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("non-proxy request status = %d", resp.StatusCode)
	}
	// CONNECT with no target.
	direct := relayHandler(egress.Chain{})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodConnect, "http://relay.example/", nil)
	req.Host = ""
	direct.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("CONNECT without host = %d", rec.Code)
	}
	// Failed upstream dial -> 502.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := ln.Addr().String()
	_ = ln.Close()
	badChain, err := egress.Parse("http://" + dead)
	if err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodConnect, "http://relay.example/", nil)
	req.Host = "198.51.100.9:443"
	relayHandler(badChain).ServeHTTP(rec, req)
	if rec.Code != http.StatusBadGateway {
		t.Errorf("failed upstream CONNECT = %d %q", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "http://198.51.100.9/x", nil)
	relayHandler(badChain).ServeHTTP(rec, req)
	if rec.Code != http.StatusBadGateway {
		t.Errorf("failed upstream GET = %d", rec.Code)
	}
	// Successful dial but the writer cannot be hijacked (ResponseRecorder).
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodConnect, "http://relay.example/", nil)
	req.Host = "127.0.0.1:1"
	relayHandler(egress.Chain{}).ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError && rec.Code != http.StatusBadGateway {
		t.Errorf("non-hijackable CONNECT = %d", rec.Code)
	}
}

func TestResolveForChain(t *testing.T) {
	ctx := context.Background()
	if got, err := resolveForChain(ctx, nil, "127.0.0.1:443"); err != nil || got != "127.0.0.1:443" {
		t.Errorf("IPv4 literal = %q, %v", got, err)
	}
	if _, err := resolveForChain(ctx, nil, "[2001:db8::1]:443"); err == nil || !strings.Contains(err.Error(), "IPv6") {
		t.Errorf("IPv6 literal = %v", err)
	}
	if _, err := resolveForChain(ctx, nil, "no-port"); err == nil {
		t.Error("missing port accepted")
	}
	if got, err := resolveForChain(ctx, nil, "localhost:80"); err != nil || !strings.HasPrefix(got, "127.") {
		t.Errorf("localhost resolve = %q, %v", got, err)
	}
	deadLn, _ := net.Listen("tcp", "127.0.0.1:0")
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()
	res := &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		return net.Dial("tcp", deadAddr)
	}}
	if b, err := resolveForChain(ctx, res, "nowhere.invalid:80"); err == nil {
		t.Errorf("unresolvable host = %q", b)
	}
	// Custom resolver that answers with no IPv4 records.
	if _, err := resolveForChain(ctx, &net.Resolver{PreferGo: true, Dial: func(_ context.Context, _, _ string) (net.Conn, error) {
		return nil, io.EOF
	}}, "example.invalid:80"); err == nil {
		t.Error("resolver error accepted")
	}
}

func TestRunRelayRefusals(t *testing.T) {
	var stderr bytes.Buffer
	if err := runRelay(context.Background(), []string{"-bad"}, &stderr); err != errUsage {
		t.Errorf("bad flag err = %v", err)
	}
	t.Setenv(egress.EnvChain, "")
	if err := runRelay(context.Background(), nil, &stderr); err == nil || !strings.Contains(err.Error(), egress.EnvChain) {
		t.Errorf("no chain err = %v", err)
	}
	t.Setenv(egress.EnvChain, "ftp://bad")
	if err := runRelay(context.Background(), nil, &stderr); err == nil {
		t.Error("invalid chain accepted")
	}
	t.Setenv(egress.EnvChain, "http://127.0.0.1:1")
	if err := runRelay(context.Background(), []string{"-listen", "bad-address"}, &stderr); err == nil {
		t.Error("invalid listen address accepted")
	}
	// A cancelled context stops the server cleanly.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	// Find a free port, then run until canceled.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	done := make(chan error, 1)
	go func() { done <- runRelay(ctx, []string{"-listen", addr}, io.Discard) }()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("cancelled relay = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Error("relay did not stop when context cancelled")
	}
}
