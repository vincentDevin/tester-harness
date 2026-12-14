// Package egress provides operator-supplied outbound proxy chains: the
// harness is a client of egress infrastructure the operator controls, an
// ordered list of HTTP/HTTPS CONNECT proxies through which target and feed
// connections can be tunnelled. No external proxy client is required.
package egress

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// EnvChain is the environment variable naming the operator's proxy chain:
// comma-separated http:// or https:// proxy URLs (credentials allowed).
const EnvChain = "HARNESS_EGRESS_PROXY_CHAIN"

const maxHops = 8

// Chain is an ordered list of proxies. The zero value is disabled and dials
// directly.
type Chain struct {
	hops []*url.URL
	// tlsFor lets tests trust a private test CA; production leaves it nil.
	tlsFor func(serverName string) *tls.Config
}

// Parse reads a comma-separated proxy chain. Each hop must be an http(s) URL
// naming a host, with no path, query or fragment.
func Parse(raw string) (Chain, error) {
	var c Chain
	for i, part := range strings.Split(raw, ",") {
		s := strings.TrimSpace(part)
		if s == "" {
			continue
		}
		if len(c.hops) >= maxHops {
			return Chain{}, fmt.Errorf("proxy chain has more than %d hops", maxHops)
		}
		u, err := url.Parse(s)
		if err != nil {
			return Chain{}, fmt.Errorf("proxy chain hop %d: %w", i+1, err)
		}
		u.Scheme = strings.ToLower(u.Scheme)
		if u.Scheme != "http" && u.Scheme != "https" {
			return Chain{}, fmt.Errorf("proxy chain hop %d: unsupported scheme %q (use http or https)", i+1, u.Scheme)
		}
		if u.Hostname() == "" {
			return Chain{}, fmt.Errorf("proxy chain hop %d: missing host", i+1)
		}
		if u.Opaque != "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
			return Chain{}, fmt.Errorf("proxy chain hop %d: proxy URL must not carry a path, query or fragment", i+1)
		}
		if p := u.Port(); p != "" {
			if n := parsePort(p); n < 1 || n > 65535 {
				return Chain{}, fmt.Errorf("proxy chain hop %d: invalid port %q", i+1, p)
			}
		}
		u.Path = ""
		c.hops = append(c.hops, u)
	}
	return c, nil
}

func parsePort(p string) int {
	n := 0
	for _, r := range p {
		if r < '0' || r > '9' {
			return 0
		}
		n = n*10 + int(r-'0')
		if n > 65535 {
			return n
		}
	}
	return n
}

// ParseEnv parses EnvChain.
func ParseEnv() (Chain, error) {
	c, err := Parse(os.Getenv(EnvChain))
	if err != nil {
		return Chain{}, fmt.Errorf("%s: %w", EnvChain, err)
	}
	return c, nil
}

// Enabled reports whether at least one proxy hop is configured.
func (c Chain) Enabled() bool { return len(c.hops) > 0 }

// Raw returns the chain with credentials, for passing to a trusted child
// process's environment. Never log it.
func (c Chain) Raw() string {
	parts := make([]string, 0, len(c.hops))
	for _, h := range c.hops {
		parts = append(parts, h.String())
	}
	return strings.Join(parts, ",")
}

// String renders the chain with proxy passwords redacted; it is safe to log.
func (c Chain) String() string {
	if !c.Enabled() {
		return ""
	}
	parts := make([]string, 0, len(c.hops))
	for _, h := range c.hops {
		clone := *h
		if clone.User != nil {
			name := clone.User.Username()
			if _, has := clone.User.Password(); has {
				clone.User = url.UserPassword(name, "REDACTED")
			}
		}
		parts = append(parts, clone.String())
	}
	return strings.Join(parts, ",")
}

// Hostnames lists the proxy hosts, for adding the operator's egress
// infrastructure to an engagement gateway's operator-owned allow-list.
func (c Chain) Hostnames() []string {
	out := make([]string, 0, len(c.hops))
	seen := map[string]bool{}
	for _, h := range c.hops {
		name := strings.ToLower(h.Hostname())
		if name != "" && !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	return out
}

// ProxyAddr returns a proxy URL's host:port, supplying the scheme's default
// port when absent.
func ProxyAddr(u *url.URL) string {
	port := u.Port()
	if port == "" {
		if strings.EqualFold(u.Scheme, "https") {
			port = "443"
		} else {
			port = "80"
		}
	}
	return net.JoinHostPort(u.Hostname(), port)
}

// DialContext connects to addr through every proxy hop in order. Each hop is
// an HTTP CONNECT tunnel to the next hop (and the last hop tunnels to addr).
func (c Chain) DialContext(ctx context.Context, network, addr string, base *net.Dialer) (net.Conn, error) {
	if base == nil {
		base = &net.Dialer{}
	}
	if !c.Enabled() {
		return base.DialContext(ctx, network, addr)
	}
	first := c.hops[0]
	conn, err := base.DialContext(ctx, "tcp", ProxyAddr(first))
	if err != nil {
		return nil, fmt.Errorf("dial proxy 1: %w", err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = conn.Close()
		}
	}()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if first.Scheme == "https" {
		next, err := c.tlsToProxy(ctx, conn, first.Hostname())
		if err != nil {
			return nil, fmt.Errorf("proxy 1: %w", err)
		}
		conn = next
	}
	for i, hop := range c.hops {
		target := addr
		if i+1 < len(c.hops) {
			target = ProxyAddr(c.hops[i+1])
		}
		next, err := connect(ctx, conn, target, hop)
		if err != nil {
			return nil, fmt.Errorf("proxy %d: %w", i+1, err)
		}
		conn = next
		if i+1 < len(c.hops) && c.hops[i+1].Scheme == "https" {
			next, err := c.tlsToProxy(ctx, conn, c.hops[i+1].Hostname())
			if err != nil {
				return nil, fmt.Errorf("proxy %d: %w", i+2, err)
			}
			conn = next
		}
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return nil, fmt.Errorf("clear proxy deadline: %w", err)
	}
	ok = true
	return conn, nil
}

func (c Chain) tlsToProxy(ctx context.Context, conn net.Conn, serverName string) (net.Conn, error) {
	cfg := &tls.Config{
		ServerName: serverName, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"},
	}
	if c.tlsFor != nil {
		if custom := c.tlsFor(serverName); custom != nil {
			cfg = custom
		}
	}
	tc := tls.Client(conn, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("TLS to proxy: %w", err)
	}
	return tc, nil
}

// bufferedConn reads bytes already buffered during CONNECT response parsing
// before reading from the underlying connection.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func connect(ctx context.Context, conn net.Conn, target string, hop *url.URL) (net.Conn, error) {
	if deadline, has := ctx.Deadline(); has {
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, fmt.Errorf("set deadline: %w", err)
		}
	}
	req := &http.Request{
		Method: http.MethodConnect, URL: &url.URL{Opaque: target}, Host: target, Header: make(http.Header),
	}
	if hop != nil && hop.User != nil {
		password, _ := hop.User.Password()
		token := base64.StdEncoding.EncodeToString([]byte(hop.User.Username() + ":" + password))
		req.Header.Set("Proxy-Authorization", "Basic "+token)
	}
	if err := req.Write(conn); err != nil {
		return nil, fmt.Errorf("write CONNECT request: %w", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		return nil, fmt.Errorf("read CONNECT response: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("proxy refused a tunnel to %s: %s", target, resp.Status)
	}
	return &bufferedConn{Conn: conn, r: br}, nil
}
