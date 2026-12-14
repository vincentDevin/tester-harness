package egress

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type testProxy struct {
	addr string
	mu   sync.Mutex
	seen []string
}

func startTestProxy(t *testing.T) *testProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	p := &testProxy{addr: ln.Addr().String()}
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

func TestInfraClientUsesOperatorProxyChain(t *testing.T) {
	t.Parallel()
	var hitMu sync.Mutex
	var path string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitMu.Lock()
		path = r.URL.Path
		hitMu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	p2 := startTestProxy(t)
	p1 := startTestProxy(t)
	chain, err := Parse("http://" + p1.addr + ",http://" + p2.addr)
	if err != nil {
		t.Fatal(err)
	}
	g := New(Config{Proxies: chain})
	c, err := g.InfraClient(srv.URL+"/base", Timeout(3*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Get(srv.URL + "/hello")
	if err != nil || resp.StatusCode != http.StatusNoContent {
		t.Fatalf("GET via proxy chain = %v %v", resp, err)
	}
	_ = resp.Body.Close()
	hitMu.Lock()
	gotPath := path
	hitMu.Unlock()
	if gotPath != "/hello" {
		t.Errorf("target path = %q", gotPath)
	}
	p1.mu.Lock()
	seen1 := append([]string{}, p1.seen...)
	p1.mu.Unlock()
	if len(seen1) != 1 || seen1[0] != p2.addr {
		t.Errorf("first proxy saw %v, want CONNECT to %s", seen1, p2.addr)
	}
	p2.mu.Lock()
	seen2 := append([]string{}, p2.seen...)
	p2.mu.Unlock()
	if len(seen2) != 1 || !strings.HasPrefix(seen2[0], "127.0.0.1:") {
		t.Errorf("second proxy saw %v, want the target address", seen2)
	}
}

func TestInfraClientProxyChainFailureReportsDenial(t *testing.T) {
	t.Parallel()
	var target string
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { target = r.URL.Path }))
	defer srv.Close()
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := ln.Addr().String()
	_ = ln.Close()
	chain, err := Parse("http://" + dead)
	if err != nil {
		t.Fatal(err)
	}
	d := &denials{}
	g := New(Config{Proxies: chain, OnDenied: d.record})
	c, err := g.InfraClient(srv.URL+"/base", Timeout(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Get(srv.URL + "/x")
	if resp != nil {
		resp.Body.Close()
	}
	if err == nil {
		t.Fatal("request through dead proxy succeeded")
	}
	if target != "" {
		t.Errorf("target was reached: %q", target)
	}
	if d.count() != 1 || !strings.Contains(d.last().Reason, "operator proxy chain") {
		t.Errorf("denial = %+v (%d)", d.last(), d.count())
	}
}
