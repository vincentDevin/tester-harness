// Package h2transport shares the TLS and CONNECT setup used by native HTTP/2
// probes. Target traffic still travels through the engagement's configured
// proxy when one is present.
package h2transport

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"time"

	"tester-harness/internal/egress"
	"tester-harness/internal/tlsprofile"
)

// ProxyFunc selects a proxy for a request.
type ProxyFunc func(*http.Request) (*url.URL, error)

// ClientTLS builds the target-side TLS configuration shared by the probes.
func ClientTLS(insecure bool, cert, key, cacert string) (*tls.Config, error) {
	cfg := &tls.Config{InsecureSkipVerify: insecure} //nolint:gosec // opt-in for self-signed test targets
	if cert != "" {
		pair, err := tls.LoadX509KeyPair(cert, key)
		if err != nil {
			return nil, fmt.Errorf("the client certificate: %w", err)
		}
		cfg.Certificates = []tls.Certificate{pair}
	}
	if cacert != "" {
		pem, err := os.ReadFile(cacert) //nolint:gosec // the operator names the file; the executor keeps it in the workspace
		if err != nil {
			return nil, fmt.Errorf("the CA certificates: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s holds no PEM certificate", cacert)
		}
		cfg.RootCAs = pool
	}
	tlsprofile.ApplyEnv(cfg)
	return cfg, nil
}

// TunnelDialer dials addr directly or through a CONNECT tunnel. scheme is the
// target URL scheme used for proxy selection (http or https).
func TunnelDialer(proxy ProxyFunc, scheme string) func(context.Context, string, string) (net.Conn, error) {
	if chain, err := egress.ParseEnv(); err == nil && chain.Enabled() {
		return func(ctx context.Context, network, addr string) (net.Conn, error) {
			return chain.DialContext(ctx, network, addr, nil)
		}
	}
	return tunnelDialer(proxy, scheme, nil)
}

func tunnelDialer(proxy ProxyFunc, scheme string, proxyTLSConfig func(string) *tls.Config) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		var via *url.URL
		if proxy != nil {
			var err error
			via, err = proxy(&http.Request{URL: &url.URL{Scheme: scheme, Host: addr}})
			if err != nil {
				return nil, fmt.Errorf("select proxy: %w", err)
			}
		}
		var d net.Dialer
		if via == nil {
			return d.DialContext(ctx, network, addr)
		}
		if via.Scheme != "http" && via.Scheme != "https" {
			return nil, fmt.Errorf("unsupported proxy scheme %q", via.Scheme)
		}
		proxyAddr, err := ProxyAddr(via)
		if err != nil {
			return nil, err
		}
		conn, err := d.DialContext(ctx, network, proxyAddr)
		if err != nil {
			return nil, fmt.Errorf("dial proxy: %w", err)
		}
		closeOnCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
		ok := false
		defer func() {
			closeOnCancel()
			if !ok {
				_ = conn.Close()
			}
		}()

		if deadline, has := ctx.Deadline(); has {
			if err := conn.SetDeadline(deadline); err != nil {
				return nil, fmt.Errorf("set proxy deadline: %w", err)
			}
		}
		if via.Scheme == "https" {
			cfg := &tls.Config{ServerName: via.Hostname(), NextProtos: []string{"http/1.1"}}
			if proxyTLSConfig != nil {
				cfg = proxyTLSConfig(via.Hostname())
			}
			proxyConn := tls.Client(conn, cfg)
			if err := proxyConn.HandshakeContext(ctx); err != nil {
				return nil, fmt.Errorf("TLS to proxy: %w", err)
			}
			conn = proxyConn
		}

		req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: addr}, Host: addr, Header: make(http.Header)}
		if via.User != nil {
			password, _ := via.User.Password()
			req.SetBasicAuth(via.User.Username(), password)
			req.Header.Set("Proxy-Authorization", req.Header.Get("Authorization"))
			req.Header.Del("Authorization")
		}
		br := bufio.NewReader(conn)
		if err := req.Write(conn); err != nil {
			return nil, fmt.Errorf("write CONNECT request: %w", err)
		}
		resp, err := http.ReadResponse(br, req)
		if err != nil {
			return nil, fmt.Errorf("read CONNECT response: %w", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("proxy %s refused a tunnel to %s: %s", via.Host, addr, resp.Status)
		}
		if err := conn.SetDeadline(time.Time{}); err != nil {
			return nil, fmt.Errorf("clear proxy deadline: %w", err)
		}
		ok = true
		return &BufferedConn{Conn: conn, reader: br}, nil
	}
}

// ProxyAddr returns a proxy host:port, supplying its standard port when absent.
func ProxyAddr(u *url.URL) (string, error) {
	if u == nil || u.Hostname() == "" {
		return "", fmt.Errorf("proxy URL must name a host")
	}
	if u.Port() != "" {
		return u.Host, nil
	}
	switch u.Scheme {
	case "http":
		return net.JoinHostPort(u.Hostname(), "80"), nil
	case "https":
		return net.JoinHostPort(u.Hostname(), "443"), nil
	default:
		return "", fmt.Errorf("unsupported proxy scheme %q", u.Scheme)
	}
}

// BufferedConn reads bytes already buffered while parsing the CONNECT reply
// before reading from the underlying socket.
type BufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *BufferedConn) Read(p []byte) (int, error) { return c.reader.Read(p) }
