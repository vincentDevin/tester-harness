package mitm

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// grpcHandler answers like a gRPC server: a framed reply, then its status
// in a trailer. It echoes the request's protocol and TE so a test can see
// what reached it.
func grpcHandler(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	w.Header().Set("Content-Type", "application/grpc")
	w.Header().Set("X-Seen", fmt.Sprintf("%s te=%s body=%x", r.Proto, r.Header.Get("Te"), body))
	_, _ = w.Write([]byte{0, 0, 0, 0, 2, 0x08, 0x01})
	w.Header().Set(http.TrailerPrefix+"Grpc-Status", "0")
	w.Header().Set(http.TrailerPrefix+"Grpc-Message", "ok")
}

// h2Proxy is a proxy over a fresh CA that allows every host, the pool that
// trusts its CA, and what it records.
func h2Proxy(t *testing.T) (*url.URL, *x509.CertPool, *recorder) {
	t.Helper()
	ca := newTestCA(t)
	rec := &recorder{}
	srv := httptest.NewServer(&Proxy{CA: ca, MaxBody: 1 << 10, Record: rec.add, Allow: func(string) bool { return true }})
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	trust := x509.NewCertPool()
	trust.AppendCertsFromPEM(ca.CertPEM())
	return u, trust, rec
}

// h2OnlyClient offers ALPN h2 alone through the proxy, as gRPC clients do.
func h2OnlyClient(proxy *url.URL, trust *x509.CertPool) *http.Client {
	p := new(http.Protocols)
	p.SetHTTP2(true)
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Protocols: p, Proxy: http.ProxyURL(proxy),
		TLSClientConfig: &tls.Config{RootCAs: trust, NextProtos: []string{"h2"}}}}
}

// connectDial opens a CONNECT tunnel to addr through proxy.
func connectDial(proxy *url.URL) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		conn, err := d.DialContext(ctx, network, proxy.Host)
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", addr, addr)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil || resp.StatusCode != http.StatusOK {
			if resp != nil {
				resp.Body.Close()
			}
			_ = conn.Close()
			return nil, fmt.Errorf("CONNECT %s: %v %v", addr, resp, err)
		}
		resp.Body.Close()
		return conn, nil
	}
}

func h2cTarget(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.Config.Protocols = new(http.Protocols)
	srv.Config.Protocols.SetUnencryptedHTTP2(true)
	srv.Start()
	t.Cleanup(srv.Close)
	return srv
}

// A gRPC call over TLS, from a client that offers only h2, is intercepted
// and reaches the target as HTTP/2 with its TE and trailers intact: the
// capture-enabled call no longer fails, nor poisons its host.
func TestInterceptsHTTP2ForGRPC(t *testing.T) {
	t.Parallel()
	target := httptest.NewUnstartedServer(http.HandlerFunc(grpcHandler))
	target.EnableHTTP2 = true
	target.StartTLS()
	defer target.Close()
	proxy, trust, rec := h2Proxy(t)
	client := h2OnlyClient(proxy, trust)

	for range 2 {
		req, _ := http.NewRequest(http.MethodPost, target.URL+"/pkg.v1.Svc/Get", bytes.NewReader([]byte{0, 0, 0, 0, 0}))
		req.Header.Set("Content-Type", "application/grpc")
		req.Header.Set("Te", "trailers")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("a gRPC call through capture: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.Proto != "HTTP/2.0" || resp.Trailer.Get("Grpc-Status") != "0" || !bytes.Equal(body, []byte{0, 0, 0, 0, 2, 0x08, 0x01}) ||
			resp.Header.Get("X-Seen") != "HTTP/2.0 te=trailers body=0000000000" {
			t.Fatalf("got %s %x, trailer %v, target saw %q", resp.Proto, body, resp.Trailer, resp.Header.Get("X-Seen"))
		}
		if resp.TLS.PeerCertificates[0].Issuer.CommonName != "test capture CA" {
			t.Fatal("the call was not intercepted")
		}
	}
	got := waitFor(t, rec, 2)
	for _, ex := range got {
		switch {
		case ex.Protocol != "HTTP/2.0" || ex.Method != http.MethodPost || !strings.HasSuffix(ex.URL, "/pkg.v1.Svc/Get"):
			t.Errorf("exchange = %+v", ex)
		case ex.ConnID == "" || ex.Status != 200 || ex.Tunnelled || ex.Error != "":
			t.Errorf("exchange = %+v", ex)
		case ex.ResponseTrailers.Get("Grpc-Status") != "0" || ex.ResponseTrailers.Get("Grpc-Message") != "ok":
			t.Errorf("trailers = %v", ex.ResponseTrailers)
		case !bytes.Equal(ex.RequestBody, []byte{0, 0, 0, 0, 0}) || len(ex.ResponseBody) != 7:
			t.Errorf("bodies = %x / %x", ex.RequestBody, ex.ResponseBody)
		}
	}
	if got[0].ConnID != got[1].ConnID {
		t.Errorf("two streams of one connection have conn ids %q and %q", got[0].ConnID, got[1].ConnID)
	}
}

// Cleartext HTTP/2 (h2c) rides a CONNECT with prior knowledge, as gRPC
// clients send it to a plaintext target; it is captured, not broken.
func TestCapturesH2CInsideConnect(t *testing.T) {
	t.Parallel()
	target := h2cTarget(t, grpcHandler)
	proxy, _, rec := h2Proxy(t)
	p := new(http.Protocols)
	p.SetUnencryptedHTTP2(true)
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Protocols: p, DialContext: connectDial(proxy)}}

	resp, err := client.Post(target.URL+"/pkg.v1.Svc/Get", "application/grpc", bytes.NewReader([]byte{0, 0, 0, 0, 0}))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.Trailer.Get("Grpc-Status") != "0" || !strings.HasPrefix(resp.Header.Get("X-Seen"), "HTTP/2.0") {
		t.Fatalf("trailer %v, target saw %q", resp.Trailer, resp.Header.Get("X-Seen"))
	}
	ex := waitFor(t, rec, 1)[0]
	if ex.Protocol != "HTTP/2.0" || !strings.HasPrefix(ex.URL, "http://127.0.0.1:") || ex.TLS != nil ||
		ex.ResponseTrailers.Get("Grpc-Status") != "0" {
		t.Errorf("exchange = %+v", ex)
	}
}

// HTTP/1 in the clear inside a CONNECT is captured too.
func TestCapturesHTTP1InsideConnect(t *testing.T) {
	t.Parallel()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "plain "+r.Proto)
	}))
	defer target.Close()
	proxy, _, rec := h2Proxy(t)
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DialContext: connectDial(proxy)}}
	resp, err := client.Get(target.URL + "/x")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	ex := waitFor(t, rec, 1)[0]
	if string(body) != "plain HTTP/1.1" || ex.Protocol != "HTTP/1.1" || !strings.HasPrefix(ex.URL, "http://127.0.0.1:") || ex.ConnID == "" {
		t.Errorf("got %q, exchange = %+v", body, ex)
	}
}

// A bidirectional stream passes message by message: the proxy neither
// waits for the whole request body nor holds the response in a buffer.
func TestStreamsBothWays(t *testing.T) {
	t.Parallel()
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		lines := bufio.NewScanner(r.Body)
		for lines.Scan() {
			_, _ = io.WriteString(w, "echo "+lines.Text()+"\n")
			w.(http.Flusher).Flush()
		}
	}))
	target.EnableHTTP2 = true
	target.StartTLS()
	defer target.Close()
	proxy, trust, rec := h2Proxy(t)

	pr, pw := io.Pipe()
	req, _ := http.NewRequest(http.MethodPost, target.URL+"/stream", pr)
	resp, err := h2OnlyClient(proxy, trust).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	replies := bufio.NewReader(resp.Body)
	for _, msg := range []string{"one", "two"} {
		fmt.Fprintln(pw, msg)
		line, err := replies.ReadString('\n')
		if err != nil || line != "echo "+msg+"\n" {
			t.Fatalf("reply to %q = %q, %v", msg, line, err)
		}
	}
	pw.Close()
	_, _ = io.ReadAll(replies)
	resp.Body.Close()
	ex := waitFor(t, rec, 1)[0]
	if string(ex.RequestBody) != "one\ntwo\n" || string(ex.ResponseBody) != "echo one\necho two\n" {
		t.Errorf("kept %q / %q", ex.RequestBody, ex.ResponseBody)
	}
}

// An HTTP/2 client reaches a target that speaks only HTTP/1 over TLS; an
// HTTP/1 client is never upgraded on the way.
func TestKeepsTheClientsProtocolUpstream(t *testing.T) {
	t.Parallel()
	echo := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, r.Proto) })
	h1Only := httptest.NewTLSServer(echo)
	defer h1Only.Close()
	h2Too := httptest.NewUnstartedServer(echo)
	h2Too.EnableHTTP2 = true
	h2Too.StartTLS()
	defer h2Too.Close()
	proxy, trust, rec := h2Proxy(t)

	get := func(c *http.Client, url string) string {
		t.Helper()
		resp, err := c.Get(url)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	if got := get(h2OnlyClient(proxy, trust), h1Only.URL); got != "HTTP/1.1" {
		t.Errorf("an h2 client to an HTTP/1 target arrived as %q", got)
	}
	h1Client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxy),
		TLSClientConfig: &tls.Config{RootCAs: trust}}}
	if got := get(h1Client, h2Too.URL); got != "HTTP/1.1" {
		t.Errorf("an HTTP/1 client to an h2 target arrived as %q", got)
	}
	got := waitFor(t, rec, 2)
	if got[0].Protocol != "HTTP/2.0" || got[1].Protocol != "HTTP/1.1" {
		t.Errorf("protocols = %q, %q", got[0].Protocol, got[1].Protocol)
	}
}

// A request line that arrives in pieces is still told apart as HTTP.
func TestSniffsARequestLineInPieces(t *testing.T) {
	t.Parallel()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, r.URL.Path) }))
	defer target.Close()
	proxy, _, rec := h2Proxy(t)
	addr := strings.TrimPrefix(target.URL, "http://")
	conn, err := connectDial(proxy)(context.Background(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "GET /in-pie")
	time.Sleep(50 * time.Millisecond)
	_, _ = io.WriteString(conn, "ces HTTP/1.1\r\nHost: "+addr+"\r\nConnection: close\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "/in-pieces" || waitFor(t, rec, 1)[0].Tunnelled {
		t.Errorf("got %q", body)
	}
}

// Request trailers reach the target and are recorded, masked as headers
// are.
func TestForwardsRequestTrailers(t *testing.T) {
	t.Parallel()
	seen := make(chan http.Header, 1)
	target := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		seen <- r.Trailer
	}))
	defer target.Close()
	proxy, _, rec := h2Proxy(t)
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxy)}}
	req, _ := http.NewRequest(http.MethodPost, target.URL+"/", io.NopCloser(strings.NewReader("body")))
	req.ContentLength = -1
	req.Trailer = http.Header{"X-Checksum": {"abc"}, "Authorization": {"secret"}}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if tr := <-seen; tr.Get("X-Checksum") != "abc" {
		t.Errorf("the target got trailers %v", tr)
	}
	ex := waitFor(t, rec, 1)[0]
	if ex.RequestTrailers.Get("X-Checksum") != "abc" || ex.RequestTrailers.Get("Authorization") != "[masked]" {
		t.Errorf("recorded trailers = %v", ex.RequestTrailers)
	}
}

// What is not HTTP passes through untouched, and leaves its host
// intercepted: a client offering only another ALPN protocol, one that
// speaks a protocol of its own, and one that waits for the server.
func TestPassesOtherProtocolsWithoutPoisoningTheHost(t *testing.T) {
	speakFirstWait = 200 * time.Millisecond
	t.Cleanup(func() { speakFirstWait = 3 * time.Second })

	alpnTarget := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	alpnTarget.TLS = &tls.Config{NextProtos: []string{"x-custom"}}
	alpnTarget.StartTLS()
	defer alpnTarget.Close()
	banner, _ := net.Listen("tcp", "127.0.0.1:0")
	defer banner.Close()
	go func() {
		for {
			c, err := banner.Accept()
			if err != nil {
				return
			}
			_, _ = io.WriteString(c, "220 ready\r\n")
			line, _ := bufio.NewReader(c).ReadString('\n')
			_, _ = io.WriteString(c, "got "+line)
			_ = c.Close()
		}
	}()
	https := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer https.Close()
	proxy, trust, rec := h2Proxy(t)
	dial := connectDial(proxy)

	conn, err := dial(context.Background(), "tcp", strings.TrimPrefix(alpnTarget.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	tc := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"x-custom"}}) //nolint:gosec // the target's own certificate
	if err := tc.Handshake(); err != nil || !tc.ConnectionState().PeerCertificates[0].Equal(alpnTarget.Certificate()) {
		t.Fatalf("a non-HTTP ALPN client was not passed through: %v", err)
	}
	tc.Close()

	// Waiting for the banner, then speaking; speaking a protocol of its own
	// first (a text line that is no request, binary with or without a line
	// end); or starting what looks like a request line that never ends.
	for _, c := range []struct{ speak, then string }{
		{"", "QUIT\n"}, {"HELO x\r\n", ""}, {"\x00\x01binary\n", ""}, {"\x00\x00\x00\x08", "\n"}, {"GET /never-ends", "\n"},
	} {
		conn, err := dial(context.Background(), "tcp", banner.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(conn, c.speak)
		replies := bufio.NewReader(conn)
		if first, err := replies.ReadString('\n'); err != nil || first != "220 ready\r\n" {
			t.Fatalf("speaking %q, the banner = %q, %v", c.speak, first, err)
		}
		_, _ = io.WriteString(conn, c.then)
		rest, _ := io.ReadAll(replies)
		conn.Close()
		if want := "got " + c.speak + c.then; string(rest) != want {
			t.Errorf("speaking %q, got %q, want %q", c.speak, rest, want)
		}
	}

	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxy),
		TLSClientConfig: &tls.Config{RootCAs: trust}}}
	resp, err := client.Get(https.URL)
	if err != nil {
		t.Fatalf("the host was poisoned: %v", err)
	}
	resp.Body.Close()
	got := waitFor(t, rec, 7)
	for _, ex := range got[:6] {
		if !ex.Tunnelled || ex.Error != "" {
			t.Errorf("a passed-through exchange = %+v", ex)
		}
	}
	if got[6].Tunnelled || got[6].Status != 200 {
		t.Errorf("HTTPS after the pass-throughs = %+v", got[6])
	}
}

// A handshake the client did not give up on, but which cannot complete,
// is not called a refusal; the host is still passed through from then on.
func TestNamesAFailedHandshakeHonestly(t *testing.T) {
	t.Parallel()
	target := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer target.Close()
	proxy, _, rec := h2Proxy(t)
	conn, err := connectDial(proxy)(context.Background(), "tcp", strings.TrimPrefix(target.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	old := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS10}) //nolint:gosec // an old client
	_ = old.Handshake()
	old.Close()
	ex := waitFor(t, rec, 1)[0]
	if !strings.Contains(ex.Error, "the interception handshake failed") || strings.Contains(ex.Error, "refused") {
		t.Errorf("exchange = %+v", ex)
	}
}

func TestRefused(t *testing.T) {
	t.Parallel()
	for err, want := range map[error]bool{
		&net.OpError{Op: "remote error", Err: errors.New("tls: bad certificate")}: true,
		io.EOF:                                   true,
		fmt.Errorf("x: %w", io.ErrUnexpectedEOF): true,
		&net.OpError{Op: "local error", Err: errors.New("tls: no versions")}: false,
		errors.New("tls: client offered only unsupported versions"):          false,
	} {
		if got := refused(err); got != want {
			t.Errorf("refused(%v) = %v", err, got)
		}
	}
}

func TestHelpers(t *testing.T) {
	t.Parallel()
	if !hasToken([]string{"deflate, Trailers"}, "trailers") || hasToken([]string{"deflate"}, "trailers") {
		t.Error("hasToken")
	}
	if maskedTrailers(http.Header{"X": nil}) != nil || maskedTrailers(nil) != nil {
		t.Error("maskedTrailers kept a trailer with no value")
	}
	if !speaksHTTP(nil) || !speaksHTTP([]string{"x", "http/1.1"}) || speaksHTTP([]string{"x"}) {
		t.Error("speaksHTTP")
	}
	if _, err := helloOf(bufio.NewReader(strings.NewReader("\x16\x03\x01"))); err == nil {
		t.Error("a short record parsed")
	}
	if _, err := helloOf(bufio.NewReader(strings.NewReader("\x16\x03\x01\x00\x02ab"))); err == nil {
		t.Error("a record that is no ClientHello parsed")
	}
	if _, err := helloOf(bufio.NewReader(strings.NewReader("\x16\x03\x01\x00\x09ab"))); err == nil {
		t.Error("a record cut short parsed")
	}
	rt := &http.Transport{}
	if (&Proxy{Transport: rt}).roundTripper(httptest.NewRequest(http.MethodGet, "/", nil), "https") != rt {
		t.Error("the Transport set was not used")
	}
	r := &replay{r: bytes.NewReader(nil)}
	if r.Close() != nil || r.LocalAddr() == nil || r.RemoteAddr() == nil || r.SetDeadline(time.Time{}) != nil ||
		r.SetReadDeadline(time.Time{}) != nil || r.SetWriteDeadline(time.Time{}) != nil {
		t.Error("replay")
	}
}
