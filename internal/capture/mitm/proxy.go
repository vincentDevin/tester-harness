// Package mitm is the capture proxy: it forwards and records the HTTP a
// sandbox's tools make, intercepting HTTPS with certificates from a
// capture.CA. It runs in the egress gateway (cmd/capture-proxy); the harness
// never links it, so the harness process opens no connection through it.
package mitm

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"tester-harness/internal/capture"
	"time"
)

// DeconflictionHeader carries the opt-in marker that attributes forwarded
// traffic to the harness. The name is generic and carries no lab identity.
const DeconflictionHeader = "X-Harness-Deconfliction"

// hopHeaders belong to one connection and are not forwarded.
var hopHeaders = []string{"Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Proxy-Connection",
	"Te", "Trailer", "Transfer-Encoding", "Upgrade"}

const (
	// helloMax holds the largest TLS record, so a ClientHello can be read
	// ahead in full.
	helloMax = 5 + 1<<14 + 2048
	// h2Preface opens an HTTP/2 connection with prior knowledge.
	h2Preface = "PRI * HTTP/2.0"
	// maxRequestLine is the longest request line told apart from other
	// protocols; a longer one passes through untouched.
	maxRequestLine = 8 << 10
)

var (
	// requestLine is the first line of an HTTP/1 request, and
	// partialRequestLine what may yet become one.
	requestLine        = regexp.MustCompile(`^[A-Z]{3,10} [!-~]+ HTTP/1\.[01]\r?\n$`)
	partialRequestLine = regexp.MustCompile(`^[A-Z]{1,10}( [!-~]*( [A-Z0-9/.]*\r?)?)?$`)
	// waits are how long a tunnel's client gets to speak first, and to
	// finish a TLS handshake or its first request. Tests shorten them.
	speakFirstWait = 3 * time.Second
	handshakeWait  = 30 * time.Second
	// bodyWait is how long a finished exchange waits for its request body
	// to be let go before it is recorded.
	bodyWait = time.Second
)

// Proxy forwards and records the HTTP a sandbox's tools make.
type Proxy struct {
	CA *capture.CA
	// Allow says whether host may be reached; the proxy refuses any other.
	Allow func(host string) bool
	// Record receives each exchange once it is complete.
	Record func(capture.Exchange)
	// MaxBody caps how much of each body is kept; the rest still passes.
	MaxBody int64
	// DeconflictionMarker, when set, is sent on every forwarded request as the
	// DeconflictionHeader so a defender can attribute the traffic to the
	// harness. Empty (the default) injects nothing — the opt-in opsec choice.
	DeconflictionMarker string
	// Transport, when set, makes every upstream request. Without it the
	// proxy speaks to the target in the protocol the client spoke, and
	// accepts what the target presents. Dial opens upstream connections.
	Transport http.RoundTripper
	Dial      func(ctx context.Context, network, addr string) (net.Conn, error)

	// tunnelled are the hosts whose clients refused the interception
	// certificate; their traffic passes untouched from then on.
	tunnelled sync.Map
	// clientAuth says, per host:port, whether its server asks for a client
	// certificate. The proxy never holds the client's key, so such a target
	// is passed through rather than intercepted.
	clientAuth sync.Map
	once       sync.Once
	upstream   map[string]http.RoundTripper
}

// Upstream transports, by the protocol a request reaches the target in.
const (
	upHTTP1 = "http/1.1"
	upH2    = "h2"
	upH2C   = "h2c"
)

// roundTripper is the transport that reaches target in the protocol the
// client spoke: HTTP/1 stays HTTP/1, so a tool's request reaches the target
// as it sent it; HTTP/2 prefers HTTP/2 over TLS and falls back to HTTP/1
// when the target offers only that; cleartext HTTP/2 stays cleartext.
func (p *Proxy) roundTripper(r *http.Request, scheme string) http.RoundTripper {
	if p.Transport != nil {
		return p.Transport
	}
	p.once.Do(func() {
		protocols := func(set func(*http.Protocols)) *http.Protocols {
			pr := new(http.Protocols)
			set(pr)
			return pr
		}
		// Each transport has a config of its own: enabling HTTP/2 adds to
		// the config's protocols in place.
		insecure := func() *tls.Config {
			return &tls.Config{InsecureSkipVerify: true} //nolint:gosec // the tool chose whether to trust the target; Verified records it
		}
		p.upstream = map[string]http.RoundTripper{
			upHTTP1: &http.Transport{DialContext: p.dial, ResponseHeaderTimeout: 2 * time.Minute, TLSClientConfig: insecure(),
				Protocols: protocols(func(pr *http.Protocols) { pr.SetHTTP1(true) })},
			upH2: &http.Transport{DialContext: p.dial, ResponseHeaderTimeout: 2 * time.Minute, TLSClientConfig: insecure(),
				Protocols: protocols(func(pr *http.Protocols) { pr.SetHTTP1(true); pr.SetHTTP2(true) })},
			upH2C: &http.Transport{DialContext: p.dial, ResponseHeaderTimeout: 2 * time.Minute,
				Protocols: protocols(func(pr *http.Protocols) { pr.SetUnencryptedHTTP2(true) })},
		}
	})
	switch {
	case r.ProtoMajor < 2:
		return p.upstream[upHTTP1]
	case scheme == "http":
		return p.upstream[upH2C]
	}
	return p.upstream[upH2]
}

func (p *Proxy) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if p.Dial != nil {
		return p.Dial(ctx, network, addr)
	}
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

func (p *Proxy) record(ex capture.Exchange, start time.Time) {
	ex.DurationMS = time.Since(start).Milliseconds()
	if p.Record != nil {
		p.Record(ex)
	}
}

// ServeHTTP proxies an absolute-form request or a CONNECT.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodConnect:
		p.connect(w, r)
	case r.URL.IsAbs():
		p.forward(w, r, r.URL, "")
	default:
		http.Error(w, "capture proxy: only proxy requests are served", http.StatusBadRequest)
	}
}

func (p *Proxy) allowed(w http.ResponseWriter, host string) bool {
	if p.Allow != nil && p.Allow(host) {
		return true
	}
	http.Error(w, "capture proxy: "+host+" is outside the engagement's scope", http.StatusForbidden)
	return false
}

// forward sends r to target and records the exchange. connID names the
// connection the proxy took over that r came on, if any.
func (p *Proxy) forward(w http.ResponseWriter, r *http.Request, target *url.URL, connID string) {
	host := target.Hostname()
	if !p.allowed(w, host) {
		return
	}
	start := time.Now()
	ex := capture.Exchange{ID: rand.Text(), StartedAt: start.UTC(), Host: host, Protocol: r.Proto, ConnID: connID,
		Method: r.Method, URL: target.String(), RequestHeaders: capture.MaskCredentials(r.Header)}
	// Both directions stream, so a request body is kept as it passes:
	// reading it ahead would stall a client that waits for a reply first.
	_ = http.NewResponseController(w).EnableFullDuplex()
	reqBody := &capBuffer{max: p.MaxBody}
	out := r.Clone(r.Context())
	out.URL, out.RequestURI, out.Host = target, "", target.Host
	out.Body = http.NoBody
	var tee *teeBody
	if r.ContentLength != 0 {
		tee = &teeBody{ReadCloser: r.Body, to: reqBody, done: make(chan struct{})}
		out.Body = tee
	}
	// The same map, so trailers that arrive after the body still go on.
	out.Trailer = r.Trailer
	dropHop(out.Header)
	// Opt-in deconfliction: when a marker is configured, every forwarded
	// request carries it so a defender can attribute this traffic to the
	// harness. Off (empty) by default — the stealthy posture adds nothing.
	if p.DeconflictionMarker != "" {
		out.Header.Set(DeconflictionHeader, p.DeconflictionMarker)
	}
	// TE is hop-by-hop, but "trailers" says the client takes them: gRPC
	// needs it to reach the target.
	if hasToken(r.Header.Values("Te"), "trailers") {
		out.Header.Set("Te", "trailers")
	}
	keepRequest := func() {
		// The upstream request closes the body once it is done with it,
		// which may be after the response.
		if tee != nil {
			select {
			case <-tee.done:
			case <-time.After(bodyWait):
			}
		}
		ex.RequestBody, ex.RequestTruncated = reqBody.kept()
		ex.RequestTrailers = maskedTrailers(r.Trailer)
	}
	resp, err := p.roundTripper(r, target.Scheme).RoundTrip(out)
	if err != nil {
		ex.Error = err.Error()
		keepRequest()
		p.record(ex, start)
		http.Error(w, "capture proxy: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	ex.Status, ex.ResponseHeaders, ex.TLS = resp.StatusCode, capture.MaskCredentials(resp.Header), summarise(resp.TLS, host)
	for k, vs := range resp.Header {
		w.Header()[k] = append([]string(nil), vs...)
	}
	dropHop(w.Header())
	w.WriteHeader(resp.StatusCode)
	// A client may wait for the headers before it sends any more.
	_ = http.NewResponseController(w).Flush()
	body := &capBuffer{max: p.MaxBody}
	if _, err := io.Copy(flushing{w}, io.TeeReader(resp.Body, body)); err != nil {
		ex.Error = "response: " + err.Error()
	}
	for k, vs := range resp.Trailer {
		for _, v := range vs {
			w.Header().Add(http.TrailerPrefix+k, v)
		}
	}
	ex.ResponseBody, ex.ResponseTruncated = body.kept()
	ex.ResponseTrailers = maskedTrailers(resp.Trailer)
	keepRequest()
	p.record(ex, start)
}

// connect answers a CONNECT and serves what the client speaks inside it:
// TLS is intercepted, HTTP in the clear is forwarded, and anything else is
// passed through untouched.
func (p *Proxy) connect(w http.ResponseWriter, r *http.Request) {
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		host, port = r.Host, "443"
	}
	if !p.allowed(w, host) {
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "capture proxy: cannot take over the connection", http.StatusInternalServerError)
		return
	}
	raw, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	if _, err := io.WriteString(raw, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		_ = raw.Close()
		return
	}
	br := bufio.NewReaderSize(brw.Reader, helloMax)
	t := &tunnel{conn: &peeked{Conn: raw, r: br}, br: br, host: host, port: port, id: rand.Text(), start: time.Now()}
	if _, ok := p.tunnelled.Load(host); ok {
		p.pass(t, "")
		return
	}
	switch kind, err := t.sniff(); kind {
	case speaksTLS:
		p.intercept(t)
	case speaksH2C, speaksHTTP1:
		p.serve(t, t.conn, "http")
	case speaksNothing:
		p.record(capture.Exchange{ID: rand.Text(), StartedAt: t.start.UTC(), Host: host, ConnID: t.id,
			Error: "the client left the tunnel without sending anything: " + err.Error()}, t.start)
		_ = raw.Close()
	default:
		p.pass(t, "")
	}
}

// tunnel is a CONNECT the proxy has taken over.
type tunnel struct {
	conn       net.Conn
	br         *bufio.Reader
	host, port string
	id         string
	start      time.Time
}

func (t *tunnel) addr() string { return net.JoinHostPort(t.host, t.port) }

// What a client speaks first inside a tunnel.
type speech int

const (
	speaksOther   speech = iota
	speaksTLS            // a TLS handshake record
	speaksH2C            // the HTTP/2 preface, in the clear
	speaksHTTP1          // an HTTP/1 request line, in the clear
	speaksNothing        // it left before a byte
)

// sniff reads ahead, without consuming, what the client sends first. A
// client that waits for the server to speak is speaksOther.
func (t *tunnel) sniff() (speech, error) {
	defer func() { _ = t.conn.SetReadDeadline(time.Time{}) }()
	_ = t.conn.SetReadDeadline(time.Now().Add(speakFirstWait))
	b, err := t.br.Peek(1)
	if err != nil {
		if ne, ok := errors.AsType[net.Error](err); ok && ne.Timeout() {
			return speaksOther, nil
		}
		return speaksNothing, err
	}
	if b[0] == 0x16 {
		return speaksTLS, nil
	}
	// Read on while what has arrived could still be the start of a request
	// line; anything else is decided at once.
	for {
		b, _ = t.br.Peek(t.br.Buffered())
		if i := bytes.IndexByte(b, '\n'); i >= 0 {
			switch line := b[:i+1]; {
			case string(line) == h2Preface+"\r\n":
				return speaksH2C, nil
			case requestLine.Match(line):
				return speaksHTTP1, nil
			}
			return speaksOther, nil
		}
		if len(b) >= maxRequestLine || !partialRequestLine.Match(b) {
			return speaksOther, nil
		}
		if _, err := t.br.Peek(len(b) + 1); err != nil {
			return speaksOther, nil
		}
	}
}

// intercept terminates the client's TLS with a certificate from the CA, and
// serves the HTTP within: HTTP/2 when the client negotiates it, HTTP/1
// otherwise. A client offering only protocols other than HTTP is passed
// through, as is every later connection to a host whose client refused
// the certificate.
func (p *Proxy) intercept(t *tunnel) {
	_ = t.conn.SetReadDeadline(time.Now().Add(handshakeWait))
	hello, err := helloOf(t.br)
	_ = t.conn.SetReadDeadline(time.Time{})
	if err == nil && !speaksHTTP(hello.SupportedProtos) {
		p.pass(t, "")
		return
	}
	if p.asksClientCert(t, hello) {
		p.pass(t, "the target requests a client certificate; passed through uncaptured")
		return
	}
	tlsConn := tls.Server(t.conn, &tls.Config{
		NextProtos: []string{"h2", "http/1.1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			name := hello.ServerName
			if name == "" {
				name = t.host
			}
			return p.CA.Leaf(name)
		},
	})
	ctx, cancel := context.WithTimeout(context.Background(), handshakeWait)
	err = tlsConn.HandshakeContext(ctx)
	cancel()
	// A client refuses the certificate by aborting the handshake or, when it
	// verifies afterwards (as curl does), by leaving before its first request.
	first := bufio.NewReader(tlsConn)
	if err == nil {
		_ = tlsConn.SetReadDeadline(time.Now().Add(handshakeWait))
		_, err = first.Peek(1)
		_ = tlsConn.SetReadDeadline(time.Time{})
	}
	if ne, ok := errors.AsType[net.Error](err); ok && ne.Timeout() {
		_ = t.conn.Close()
		return
	}
	if err != nil {
		p.tunnelled.Store(t.host, true)
		why := "the interception handshake failed"
		if refused(err) {
			why = "the client refused the interception certificate"
		}
		p.record(capture.Exchange{ID: rand.Text(), StartedAt: t.start.UTC(), Host: t.host, ConnID: t.id,
			Error: why + "; " + t.host + " is tunnelled from now on: " + err.Error()}, t.start)
		_ = t.conn.Close()
		return
	}
	p.serve(t, &peeked{Conn: tlsConn, r: first}, "https")
}

// serve answers the HTTP that conn carries as the target's, at scheme.
// HTTP/2 is served by its preface: conn is not a *tls.Conn, so to the
// server it is unencrypted whether or not the proxy terminated TLS on it.
func (p *Proxy) serve(t *tunnel, conn net.Conn, scheme string) {
	authority := t.host
	if (scheme == "https" && t.port != "443") || (scheme == "http" && t.port != "80") {
		authority = t.addr()
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	srv := &http.Server{ReadHeaderTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute, Protocols: protocols,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			target := *r.URL
			target.Scheme, target.Host = scheme, authority
			p.forward(w, r, &target, t.id)
		})}
	_ = srv.Serve(&oneConn{conn: conn, done: make(chan struct{})})
}

// asksClientCert says whether the target at the tunnel's host:port asks for
// a client certificate, by a handshake of the proxy's own that offers what
// the client offered. The answer is kept for the host:port; a target that
// cannot be reached is asked again next time.
func (p *Proxy) asksClientCert(t *tunnel, hello *tls.ClientHelloInfo) bool {
	if v, ok := p.clientAuth.Load(t.addr()); ok {
		return v.(bool)
	}
	ctx, cancel := context.WithTimeout(context.Background(), handshakeWait)
	defer cancel()
	conn, err := p.dial(ctx, "tcp", t.addr())
	if err != nil {
		return false
	}
	defer func() { _ = conn.Close() }()
	cfg := &tls.Config{ServerName: t.host, InsecureSkipVerify: true} //nolint:gosec // nothing is sent on this connection
	if hello != nil {
		cfg.NextProtos = hello.SupportedProtos
		if hello.ServerName != "" {
			cfg.ServerName = hello.ServerName
		}
	}
	var asked atomic.Bool
	cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		asked.Store(true)
		return &tls.Certificate{}, nil
	}
	// A target that answered, even with an alert, has said whether it asks;
	// one that did not answer TLS at all is asked again next time.
	if err := tls.Client(conn, cfg).HandshakeContext(ctx); err != nil && !asked.Load() && !remoteAlert(err) {
		return false
	}
	p.clientAuth.Store(t.addr(), asked.Load())
	return asked.Load()
}

// pass carries the client's bytes to the target and back, untouched; why,
// if anything, says why the tunnel was not intercepted.
func (p *Proxy) pass(t *tunnel, why string) {
	ex := capture.Exchange{ID: rand.Text(), StartedAt: t.start.UTC(), Host: t.host, ConnID: t.id, Tunnelled: true, Error: why}
	up, err := p.dial(context.Background(), "tcp", t.addr())
	if err != nil {
		ex.Error = err.Error()
		if why != "" {
			ex.Error = why + ": " + err.Error()
		}
		p.record(ex, t.start)
		_ = t.conn.Close()
		return
	}
	var n atomic.Int64
	done := make(chan struct{}, 2)
	pipe := func(dst, src net.Conn) {
		c, _ := io.Copy(dst, src)
		n.Add(c)
		done <- struct{}{}
	}
	go pipe(up, t.conn)
	go pipe(t.conn, up)
	<-done
	_ = t.conn.Close()
	_ = up.Close()
	<-done
	ex.Bytes = n.Load()
	p.record(ex, t.start)
}

// helloOf reads the ClientHello at the front of br without consuming it,
// by replaying its record to a TLS server that stops once it has parsed it.
func helloOf(br *bufio.Reader) (*tls.ClientHelloInfo, error) {
	hdr, err := br.Peek(5)
	if err != nil {
		return nil, err
	}
	record, err := br.Peek(5 + int(binary.BigEndian.Uint16(hdr[3:5])))
	if err != nil {
		return nil, err
	}
	var hello *tls.ClientHelloInfo
	errParsed := errors.New("parsed")
	srv := tls.Server(&replay{r: bytes.NewReader(record)}, &tls.Config{
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			hello = h
			return nil, errParsed
		},
	})
	if err := srv.Handshake(); hello == nil {
		return nil, err
	}
	return hello, nil
}

// speaksHTTP says whether a client offering ALPN protos may speak HTTP: it
// offers none, or offers HTTP/1.1 or HTTP/2.
func speaksHTTP(protos []string) bool {
	return len(protos) == 0 || slices.Contains(protos, "h2") || slices.Contains(protos, "http/1.1")
}

// refused says whether a handshake failed because the client gave up on it:
// it sent an alert, or hung up.
func refused(err error) bool {
	return remoteAlert(err) || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) || errors.Is(err, io.ErrUnexpectedEOF)
}

// remoteAlert says whether a handshake failed on an alert the peer sent.
func remoteAlert(err error) bool {
	oe, ok := errors.AsType[*net.OpError](err)
	return ok && oe.Op == "remote error"
}

// replay is a connection that reads b and discards what is written to it.
type replay struct{ r *bytes.Reader }

func (c *replay) Read(b []byte) (int, error)       { return c.r.Read(b) }
func (c *replay) Write(b []byte) (int, error)      { return len(b), nil }
func (c *replay) Close() error                     { return nil }
func (c *replay) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *replay) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *replay) SetDeadline(time.Time) error      { return nil }
func (c *replay) SetReadDeadline(time.Time) error  { return nil }
func (c *replay) SetWriteDeadline(time.Time) error { return nil }

// peeked reads through r, which has already read ahead of its connection.
type peeked struct {
	net.Conn
	r *bufio.Reader
}

func (c *peeked) Read(b []byte) (int, error) { return c.r.Read(b) }

// teeBody keeps what is read from a body as it passes, and is done once
// it is closed.
type teeBody struct {
	io.ReadCloser
	to   *capBuffer
	once sync.Once
	done chan struct{}
}

func (t *teeBody) Read(b []byte) (int, error) {
	n, err := t.ReadCloser.Read(b)
	_, _ = t.to.Write(b[:n])
	return n, err
}

func (t *teeBody) Close() error {
	t.once.Do(func() { close(t.done) })
	return t.ReadCloser.Close()
}

// flushing sends each write to the client as it is made, so a stream's
// messages are not held back in a buffer.
type flushing struct{ w http.ResponseWriter }

func (f flushing) Write(b []byte) (int, error) {
	n, err := f.w.Write(b)
	if err == nil {
		err = http.NewResponseController(f.w).Flush()
	}
	return n, err
}

// capBuffer keeps the first max bytes written to it. The upstream request
// writes a request body's copy while the handler reads it, so it locks.
type capBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	max       int64
	truncated bool
}

func (b *capBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if room := b.max - int64(b.buf.Len()); room < int64(len(p)) {
		b.buf.Write(p[:max(room, 0)])
		b.truncated = true
		return len(p), nil
	}
	return b.buf.Write(p)
}

// kept returns a copy of what was kept, and whether more passed.
func (b *capBuffer) kept() ([]byte, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.buf.Len() == 0 {
		return nil, b.truncated
	}
	return bytes.Clone(b.buf.Bytes()), b.truncated
}

func dropHop(h http.Header) {
	for _, k := range hopHeaders {
		h.Del(k)
	}
}

// hasToken says whether a comma-separated header names token.
func hasToken(values []string, token string) bool {
	for _, v := range values {
		for t := range strings.SplitSeq(v, ",") {
			if strings.EqualFold(strings.TrimSpace(t), token) {
				return true
			}
		}
	}
	return false
}

// maskedTrailers is the trailers that carried a value, masked as headers are.
func maskedTrailers(h http.Header) http.Header {
	kept := http.Header{}
	for k, vs := range h {
		if len(vs) > 0 {
			kept[k] = vs
		}
	}
	if len(kept) == 0 {
		return nil
	}
	return capture.MaskCredentials(kept)
}

func summarise(cs *tls.ConnectionState, host string) *capture.TLSSummary {
	if cs == nil {
		return nil
	}
	s := &capture.TLSSummary{Version: tls.VersionName(cs.Version), Cipher: tls.CipherSuiteName(cs.CipherSuite)}
	if len(cs.PeerCertificates) == 0 {
		return s
	}
	leaf := cs.PeerCertificates[0]
	s.Subject, s.Issuer = leaf.Subject.String(), leaf.Issuer.String()
	inter := x509.NewCertPool()
	for _, c := range cs.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	_, err := leaf.Verify(x509.VerifyOptions{DNSName: host, Intermediates: inter})
	s.Verified = err == nil
	return s
}

// oneConn is a listener of one connection, closed when it is.
type oneConn struct {
	conn net.Conn
	once sync.Once
	done chan struct{}
}

func (l *oneConn) Accept() (net.Conn, error) {
	var c net.Conn
	l.once.Do(func() { c = &closing{Conn: l.conn, done: l.done} })
	if c != nil {
		return c, nil
	}
	<-l.done
	return nil, net.ErrClosed
}

func (l *oneConn) Close() error   { return nil }
func (l *oneConn) Addr() net.Addr { return l.conn.LocalAddr() }

type closing struct {
	net.Conn
	once sync.Once
	done chan struct{}
}

func (c *closing) Close() error {
	c.once.Do(func() { close(c.done) })
	return c.Conn.Close()
}
