package main

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"tester-harness/internal/capture"
	"tester-harness/internal/capture/mitm"
	"tester-harness/internal/h2transport"
)

// grpcFingerprint answers like a gRPC server asked for an unknown method:
// grpc-status 12 in a trailer.
func grpcFingerprint(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc-web") {
		w.Header().Set("Content-Type", "application/grpc-web+proto")
		return
	}
	w.Header().Set("Content-Type", "application/grpc")
	w.WriteHeader(http.StatusOK)
	w.Header().Set(http.TrailerPrefix+"Grpc-Status", "12")
}

// captureProxy is the sandbox's capture proxy, and what it records.
func captureProxy(t *testing.T) (proxyFunc, func() []capture.Exchange) {
	t.Helper()
	ca, err := capture.NewCA("probe test CA", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var got []capture.Exchange
	p := &mitm.Proxy{CA: ca, MaxBody: 1 << 10, Allow: func(string) bool { return true }, Record: func(ex capture.Exchange) {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, ex)
	}}
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	recorded := func() []capture.Exchange {
		mu.Lock()
		defer mu.Unlock()
		return append([]capture.Exchange(nil), got...)
	}
	return http.ProxyURL(u), recorded
}

func waitRecorded(t *testing.T, recorded func() []capture.Exchange, n int) []capture.Exchange {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if got := recorded(); len(got) >= n {
			return got
		}
	}
	t.Fatalf("recorded %d exchanges, want %d", len(recorded()), n)
	return nil
}

// Under HTTP capture, the probe goes through the capture proxy over TLS and
// h2c alike, still detects gRPC, and each probe is recorded as an HTTP/2
// exchange with the status its target sent.
func TestProbesThroughCapture(t *testing.T) {
	t.Parallel()
	tlsTarget := httptest.NewUnstartedServer(http.HandlerFunc(grpcFingerprint))
	tlsTarget.EnableHTTP2 = true
	tlsTarget.StartTLS()
	defer tlsTarget.Close()
	h2c := newH2CServer(http.HandlerFunc(grpcFingerprint))
	defer h2c.Close()
	proxy, recorded := captureProxy(t)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res := run(ctx, options{target: strings.TrimPrefix(tlsTarget.URL, "https://"), insecure: true, grpcWeb: true, timeout: 5 * time.Second, proxy: proxy})
	if !res.GRPC || !res.TLSH2 || !res.GRPCWeb || res.GRPCStatus != "12" || res.Error != "" {
		t.Fatalf("TLS through capture = %+v", res)
	}
	got := waitRecorded(t, recorded, 2)
	if ex := got[0]; ex.Protocol != "HTTP/2.0" || ex.ResponseTrailers.Get("Grpc-Status") != "12" || !strings.HasSuffix(ex.URL, probeMethod) || ex.Tunnelled {
		t.Errorf("the gRPC probe was recorded as %+v", ex)
	}
	if ex := got[1]; ex.ResponseHeaders.Get("Content-Type") != "application/grpc-web+proto" {
		t.Errorf("the gRPC-Web probe was recorded as %+v", ex)
	}

	res = run(ctx, options{target: strings.TrimPrefix(h2c.URL, "http://"), plaintext: true, timeout: 5 * time.Second, proxy: proxy})
	if !res.GRPC || !res.H2C || res.Error != "" {
		t.Fatalf("h2c through capture = %+v", res)
	}
	ex := waitRecorded(t, recorded, 3)[2]
	if ex.Protocol != "HTTP/2.0" || !strings.HasPrefix(ex.URL, "http://") || ex.ResponseTrailers.Get("Grpc-Status") != "12" {
		t.Errorf("the h2c probe was recorded as %+v", ex)
	}
}

// fakeProxy answers each CONNECT with status and records the request.
func fakeProxy(t *testing.T, status string) (*url.URL, chan *http.Request) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	seen := make(chan *http.Request, 4)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			req, err := http.ReadRequest(bufio.NewReader(c))
			if err == nil {
				seen <- req
				fmt.Fprintf(c, "HTTP/1.1 %s\r\n\r\n", status)
			}
			_ = c.Close()
		}
	}()
	return &url.URL{Scheme: "http", User: url.UserPassword("u", "p"), Host: l.Addr().String()}, seen
}

func TestTunnelDialer(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	via, seen := fakeProxy(t, "407 Proxy Authentication Required")
	_, err := tunnelDialer(http.ProxyURL(via))(ctx, "tcp", "198.51.100.10:50051")
	if err == nil || !strings.Contains(err.Error(), "refused a tunnel") {
		t.Fatalf("a refused tunnel = %v", err)
	}
	req := <-seen
	if req.Method != http.MethodConnect || req.Host != "198.51.100.10:50051" || !strings.HasPrefix(req.Header.Get("Proxy-Authorization"), "Basic ") ||
		req.Header.Get("Authorization") != "" {
		t.Errorf("CONNECT = %s %s %v", req.Method, req.Host, req.Header)
	}

	failing := func(*http.Request) (*url.URL, error) { return nil, fmt.Errorf("bad proxy setting") }
	if _, err := tunnelDialer(failing)(ctx, "tcp", "198.51.100.10:50051"); err == nil {
		t.Error("a proxy that cannot be named was ignored")
	}
	down := &url.URL{Scheme: "http", Host: "127.0.0.1:1"}
	if _, err := tunnelDialer(http.ProxyURL(down))(ctx, "tcp", "198.51.100.10:50051"); err == nil {
		t.Error("a proxy that is down answered")
	}
	silent, _ := fakeProxy(t, "")
	if _, err := tunnelDialer(http.ProxyURL(silent))(ctx, "tcp", "198.51.100.10:50051"); err == nil {
		t.Error("a proxy that answers nonsense answered")
	}
	for u, want := range map[string]string{"http://p.example": "p.example:80", "https://p.example": "p.example:443", "http://p.example:3128": "p.example:3128"} {
		parsed, _ := url.Parse(u)
		if got, err := h2transport.ProxyAddr(parsed); err != nil || got != want {
			t.Errorf("ProxyAddr(%s) = %s, %v", u, got, err)
		}
	}
}
