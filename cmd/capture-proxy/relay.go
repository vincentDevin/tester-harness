package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"tester-harness/internal/egress"
)

const defaultRelayListen = ":3128"

// runRelay runs the gateway's chain relay: sandbox HTTP clients use it as
// their proxy and it tunnels every connection through the operator-supplied
// proxy chain. It records nothing.
func runRelay(ctx context.Context, args []string, stderr io.Writer) error {
	fl := flag.NewFlagSet("relay", flag.ContinueOnError)
	fl.SetOutput(stderr)
	listen := fl.String("listen", defaultRelayListen, "`address` to listen on")
	if err := fl.Parse(args); err != nil {
		return errUsage
	}
	chain, err := egress.ParseEnv()
	if err != nil {
		return err
	}
	if !chain.Enabled() {
		return fmt.Errorf("relay needs %s", egress.EnvChain)
	}
	ln, err := net.Listen("tcp4", *listen)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: relayHandler(chain), ReadHeaderTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute}
	stop := context.AfterFunc(ctx, func() { _ = srv.Close() })
	defer stop()
	fmt.Fprintf(stderr, "capture-proxy: relaying through operator proxy chain\n")
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// relayHandler is the HTTP proxy handler for a chain relay.
func relayHandler(chain egress.Chain) http.Handler {
	return &relay{chain: chain}
}

type relay struct {
	chain egress.Chain
}

func (r *relay) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	return r.chain.DialContext(ctx, network, addr, &net.Dialer{Timeout: 30 * time.Second})
}

func (r *relay) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if req.Method == http.MethodConnect {
		r.connect(w, req)
		return
	}
	if req.URL == nil || !req.URL.IsAbs() || req.URL.Host == "" {
		http.Error(w, "relay: only proxy requests are served", http.StatusBadRequest)
		return
	}
	tr := &http.Transport{
		Proxy:               nil,
		DisableCompression:  true,
		DialContext:         r.dial,
		TLSHandshakeTimeout: 10 * time.Second,
		MaxIdleConns:        10,
		IdleConnTimeout:     90 * time.Second,
	}
	defer tr.CloseIdleConnections()
	out := req.Clone(req.Context())
	out.RequestURI = ""
	for _, h := range []string{"Proxy-Connection", "Proxy-Authorization", "Connection", "Keep-Alive", "Te", "Trailer", "Transfer-Encoding", "Upgrade"} {
		out.Header.Del(h)
	}
	resp, err := tr.RoundTrip(out)
	if err != nil {
		http.Error(w, "relay: upstream: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, vs := range resp.Header {
		w.Header()[k] = append([]string(nil), vs...)
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (r *relay) connect(w http.ResponseWriter, req *http.Request) {
	if strings.TrimSpace(req.Host) == "" {
		http.Error(w, "relay: CONNECT needs a target", http.StatusBadRequest)
		return
	}
	upstream, err := r.dial(req.Context(), "tcp4", req.Host)
	if err != nil {
		http.Error(w, "relay: "+err.Error(), http.StatusBadGateway)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = upstream.Close()
		http.Error(w, "relay: connection cannot be hijacked", http.StatusInternalServerError)
		return
	}
	client, buffered, err := hj.Hijack()
	if err != nil {
		_ = upstream.Close()
		return
	}
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		_ = client.Close()
		_ = upstream.Close()
		return
	}
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(upstream, buffered.Reader); done <- struct{}{} }()
	go func() { _, _ = io.Copy(client, upstream); done <- struct{}{} }()
	<-done
	_ = upstream.Close()
	_ = client.Close()
}

// resolveForChain resolves host:port through the gateway's resolver (or the
// system resolver when none is configured) and returns the IPv4 address, so a
// proxy chain sees the pinned address rather than resolving the name itself.
func resolveForChain(ctx context.Context, res *net.Resolver, addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", err
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return net.JoinHostPort(ip4.String(), port), nil
		}
		return "", fmt.Errorf("relay: IPv6 target %s is not forwarded", host)
	}
	if res == nil {
		res = &net.Resolver{}
	}
	ips, err := res.LookupIP(ctx, "ip4", host)
	if err != nil {
		return "", fmt.Errorf("relay: resolve %s: %w", host, err)
	}
	if len(ips) == 0 || ips[0].To4() == nil {
		return "", fmt.Errorf("relay: %s has no IPv4 address", host)
	}
	return net.JoinHostPort(ips[0].To4().String(), port), nil
}
