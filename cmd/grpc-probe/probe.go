package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"tester-harness/internal/h2transport"
	"tester-harness/internal/opsecprofile"
)

// Result is the JSON a probe run prints. It is intentionally flat so a sweep
// can ingest it directly.
type Result struct {
	Target      string `json:"target"`
	GRPC        bool   `json:"grpc"`
	GRPCWeb     bool   `json:"grpc_web"`
	TLSH2       bool   `json:"tls_h2"`
	H2C         bool   `json:"h2c"`
	ContentType string `json:"content_type,omitempty"`
	GRPCStatus  string `json:"grpc_status,omitempty"`
	Server      string `json:"server,omitempty"`
	Detail      string `json:"detail,omitempty"`
	Error       string `json:"error,omitempty"`
}

// observation is what one HTTP/2 round-trip told us about the endpoint.
type observation struct {
	reached     bool
	status      int
	contentType string
	grpcStatus  string
	grpcMessage string
	server      string
}

// probeMethod is a deliberately nonexistent gRPC method, randomized per
// process so the probe's URI is not a fixed tool-scope indicator. A real gRPC
// server answers it with grpc-status 12 (unimplemented) and an
// application/grpc content-type without invoking anything on the target.
var probeMethod = randomProbeMethod()

func randomProbeMethod() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return fmt.Sprintf("/p%s.v1.S%s/M%s", hex.EncodeToString(b[0:2]), hex.EncodeToString(b[2:5]), hex.EncodeToString(b[5:8]))
}

// randomUserAgent is the per-process fallback when no operator/engagement UA
// is supplied, so the native probe never sends a fixed built-in client string.
func randomUserAgent() string {
	return opsecprofile.RandomIdentity().UserAgent
}

// emptyFrame is a well-formed, zero-length gRPC message: a 0 compression byte
// followed by a big-endian uint32 length of 0.
var emptyFrame = []byte{0, 0, 0, 0, 0}

// isGRPC reports whether the observation looks like a gRPC response: an
// application/grpc content-type (but not application/grpc-web), or any
// grpc-status the server set.
func isGRPC(o observation) bool {
	if !o.reached {
		return false
	}
	ct := strings.ToLower(strings.TrimSpace(o.contentType))
	if strings.HasPrefix(ct, "application/grpc") && !strings.HasPrefix(ct, "application/grpc-web") {
		return true
	}
	return o.grpcStatus != ""
}

// isGRPCWeb reports whether the observation looks like a gRPC-Web response.
func isGRPCWeb(o observation) bool {
	if !o.reached {
		return false
	}
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(o.contentType)), "application/grpc-web")
}

// observe extracts the gRPC-relevant fields from a response, reading the body
// first so any trailers (grpc-status is commonly a trailer) are populated.
func observe(resp *http.Response) observation {
	_, _ = io.Copy(io.Discard, resp.Body)
	o := observation{reached: true, status: resp.StatusCode}
	o.contentType = resp.Header.Get("Content-Type")
	o.server = resp.Header.Get("Server")
	o.grpcStatus = firstNonEmpty(resp.Header.Get("Grpc-Status"), resp.Trailer.Get("Grpc-Status"))
	o.grpcMessage = firstNonEmpty(resp.Header.Get("Grpc-Message"), resp.Trailer.Get("Grpc-Message"))
	return o
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// probe sends one gRPC-shaped request over client and reports what came back.
// contentType selects a gRPC vs gRPC-Web probe.
func probe(ctx context.Context, client *http.Client, scheme, target, contentType, userAgent string) (observation, error) {
	url := scheme + "://" + target + probeMethod
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(emptyFrame))
	if err != nil {
		return observation{}, err
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Te", "trailers")
	if userAgent != "" {
		req.Header.Set("User-Agent", userAgent)
	}

	resp, err := client.Do(req)
	if err != nil {
		return observation{}, err
	}
	defer resp.Body.Close()
	return observe(resp), nil
}

// proxyFunc names the proxy a request goes through, or none. The sandbox
// names its capture proxy in the environment, so the probe's traffic is
// recorded like any other tool's.
type proxyFunc = h2transport.ProxyFunc

// h2cClient speaks cleartext HTTP/2 (h2c) with prior knowledge, using the
// standard library's native unencrypted-HTTP/2 support. Through a proxy it
// rides a CONNECT tunnel, as gRPC clients send it.
func h2cClient(timeout time.Duration, proxy proxyFunc) *http.Client {
	p := new(http.Protocols)
	p.SetUnencryptedHTTP2(true)
	return &http.Client{
		Timeout:   timeout,
		Transport: &http.Transport{Protocols: p, DialContext: tunnelDialer(proxy)},
	}
}

// h2TLSClient speaks HTTP/2 over TLS, negotiating h2 via ALPN.
func h2TLSClient(timeout time.Duration, cfg *tls.Config, proxy proxyFunc) *http.Client {
	p := new(http.Protocols)
	p.SetHTTP2(true)
	return &http.Client{
		Timeout:   timeout,
		Transport: &http.Transport{Protocols: p, Proxy: proxy, TLSClientConfig: cfg},
	}
}

// webClient is an ordinary HTTP client (HTTP/1.1 or h2) for gRPC-Web, which
// is commonly fronted by a proxy rather than served as raw h2.
func webClient(timeout time.Duration, cfg *tls.Config, proxy proxyFunc) *http.Client {
	return &http.Client{
		Timeout:   timeout,
		Transport: &http.Transport{Proxy: proxy, TLSClientConfig: cfg},
	}
}

// tunnelDialer dials addr directly, or through a CONNECT tunnel when proxy
// names a proxy for it: the standard library sends cleartext HTTP/2 to a
// proxy as if the proxy were the target, which a forward proxy cannot read.
func tunnelDialer(proxy proxyFunc) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return h2transport.TunnelDialer(proxy, "http")
}

// run performs the probes selected by opts and returns the merged result.
func run(ctx context.Context, opts options) Result {
	res := Result{Target: opts.target}
	cfg, err := clientTLS(opts.insecure, opts.cert, opts.key, opts.cacert)
	if err != nil {
		res.Error = err.Error()
		return res
	}

	var obs observation
	if opts.plaintext {
		obs, err = probe(ctx, h2cClient(opts.timeout, opts.proxy), "http", opts.target, "application/grpc", opts.userAgent)
		if err == nil && obs.reached {
			res.H2C = true
		}
	} else {
		obs, err = probe(ctx, h2TLSClient(opts.timeout, cfg.Clone(), opts.proxy), "https", opts.target, "application/grpc", opts.userAgent)
		if err == nil && obs.reached {
			res.TLSH2 = true
		}
	}
	if err != nil {
		res.Error = err.Error()
	} else if isGRPC(obs) {
		res.GRPC = true
		res.ContentType = obs.contentType
		res.GRPCStatus = obs.grpcStatus
		res.Server = obs.server
		res.Detail = describe(opts.plaintext, obs)
	}

	if opts.grpcWeb {
		scheme := "https"
		if opts.plaintext {
			scheme = "http"
		}
		client := webClient(opts.timeout, cfg.Clone(), opts.proxy)
		if wobs, werr := probe(ctx, client, scheme, opts.target, "application/grpc-web", opts.userAgent); werr == nil && isGRPCWeb(wobs) {
			res.GRPCWeb = true
			if res.ContentType == "" {
				res.ContentType = wobs.contentType
			}
		}
	}

	return res
}

func describe(plaintext bool, o observation) string {
	transport := "TLS (h2)"
	if plaintext {
		transport = "cleartext h2c"
	}
	b := strings.Builder{}
	b.WriteString("gRPC detected over ")
	b.WriteString(transport)
	if o.contentType != "" {
		b.WriteString("; content-type ")
		b.WriteString(o.contentType)
	}
	if o.grpcStatus != "" {
		b.WriteString("; grpc-status ")
		b.WriteString(o.grpcStatus)
	}
	return b.String()
}
