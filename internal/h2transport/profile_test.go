package h2transport

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"tester-harness/internal/egress"
	"tester-harness/internal/tlsprofile"
)

func TestClientTLSAppliesEnvProfile(t *testing.T) {
	t.Setenv(tlsprofile.EnvName, "")
	base, err := ClientTLS(false, "", "", "")
	if err != nil || len(base.CipherSuites) != 0 || len(base.CurvePreferences) != 0 {
		t.Fatalf("default ClientTLS = %+v, %v", base, err)
	}
	t.Setenv(tlsprofile.EnvName, "tls-b")
	cfg, err := ClientTLS(false, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	want, _ := tlsprofile.For("tls-b")
	if cfg.MinVersion != want.MinVersion || len(cfg.CipherSuites) == 0 || cfg.CipherSuites[0] != want.CipherSuites[0] ||
		len(cfg.CurvePreferences) == 0 || cfg.CurvePreferences[0] != want.Curves[0] {
		t.Errorf("profiled ClientTLS = %+v", cfg)
	}
	t.Setenv(tlsprofile.EnvName, "unknown")
	cfg2, err := ClientTLS(false, "", "", "")
	if err != nil || len(cfg2.CipherSuites) != 0 {
		t.Errorf("unknown profile changed config: %+v, %v", cfg2, err)
	}
}

func TestTunnelDialerUsesEnvOperatorChain(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	seen := make(chan *http.Request, 1)
	go func() {
		conn, err := ln.Accept()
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
	t.Setenv(egress.EnvChain, "http://"+ln.Addr().String())
	errProxy := func(*http.Request) (*url.URL, error) { return nil, context.Canceled }
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	conn, err := TunnelDialer(errProxy, "https")(ctx, "tcp", "api.example.test:443")
	if err != nil {
		t.Fatalf("chained TunnelDialer: %v", err)
	}
	defer conn.Close()
	got := make([]byte, len("TUNNEL"))
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "TUNNEL" {
		t.Fatalf("tunnel = %q, %v", got, err)
	}
	req := <-seen
	if req.Method != http.MethodConnect || req.Host != "api.example.test:443" {
		t.Errorf("chain CONNECT = %+v", req)
	}
	// Invalid chain env falls back to the supplied proxy function.
	t.Setenv(egress.EnvChain, "ftp://bad")
	if _, err := TunnelDialer(errProxy, "https")(ctx, "tcp", "api.example.test:443"); err == nil || !strings.Contains(err.Error(), "select proxy") {
		t.Errorf("invalid chain env fallback = %v", err)
	}
}

func TestClientTLSInvalidProfileEnvKeepsDefaults(t *testing.T) {
	t.Setenv(tlsprofile.EnvName, " ")
	if _, err := ClientTLS(true, "", "", ""); err != nil {
		t.Errorf("ClientTLS with blank profile: %v", err)
	}
	if c, err := ClientTLS(false, "", "", ""); err != nil || c.MinVersion != 0 && c.MinVersion != tls.VersionTLS12 {
		t.Errorf("unexpected min version: %+v", c)
	}
}
