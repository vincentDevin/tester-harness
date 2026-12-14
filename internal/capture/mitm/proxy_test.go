package mitm

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"tester-harness/internal/capture"
	"testing"
	"time"
)

func newTestCA(t *testing.T) *capture.CA {
	t.Helper()
	ca, err := capture.NewCA("test capture CA", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

// recorder collects what the proxy records.
type recorder struct {
	mu  sync.Mutex
	got []capture.Exchange
}

func (r *recorder) add(ex capture.Exchange) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = append(r.got, ex)
}

func (r *recorder) all() []capture.Exchange {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]capture.Exchange(nil), r.got...)
}

// proxied is a client of a proxy over ca that allows allow, and what it
// recorded.
func proxied(t *testing.T, ca *capture.CA, allow string, trust *x509.CertPool) (*http.Client, *recorder) {
	t.Helper()
	rec := &recorder{}
	p := &Proxy{CA: ca, MaxBody: 16, Record: rec.add, Allow: func(h string) bool { return h == allow }}
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		Proxy: http.ProxyURL(u), TLSClientConfig: &tls.Config{RootCAs: trust}, DisableKeepAlives: true,
	}}, rec
}

func waitFor(t *testing.T, rec *recorder, n int) []capture.Exchange {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if got := rec.all(); len(got) >= n {
			return got
		}
	}
	t.Fatalf("recorded %d exchanges, want %d", len(rec.all()), n)
	return nil
}

// Plain HTTP is forwarded and recorded: credentials masked, bodies kept up
// to the cap while the whole body still reaches the target.
func TestForwardRecordsAndMasks(t *testing.T) {
	t.Parallel()
	var received []byte
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received, _ = io.ReadAll(r.Body)
		w.Header().Set("Set-Cookie", "session=s3cr3t")
		_, _ = io.WriteString(w, "a response longer than sixteen bytes")
	}))
	defer target.Close()
	client, rec := proxied(t, newTestCA(t), "127.0.0.1", nil)

	body := strings.Repeat("x", 40)
	req, _ := http.NewRequest(http.MethodPost, target.URL+"/login?next=/", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer token-value")
	req.Header.Set("Cookie", "a=b")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(got) != "a response longer than sixteen bytes" || string(received) != body {
		t.Fatalf("client got %q, target got %q", got, received)
	}
	ex := waitFor(t, rec, 1)[0]
	switch {
	case ex.Method != "POST" || ex.Status != 200 || !strings.HasSuffix(ex.URL, "/login?next=/") || ex.Host != "127.0.0.1":
		t.Errorf("exchange = %+v", ex)
	case ex.RequestHeaders.Get("Authorization") != "[masked]" || ex.RequestHeaders.Get("Cookie") != "[masked]" || ex.ResponseHeaders.Get("Set-Cookie") != "[masked]":
		t.Errorf("credentials not masked: %v / %v", ex.RequestHeaders, ex.ResponseHeaders)
	case len(ex.RequestBody) != 16 || !ex.RequestTruncated || string(ex.ResponseBody) != "a response longe" || !ex.ResponseTruncated:
		t.Errorf("bodies = %q %v / %q %v", ex.RequestBody, ex.RequestTruncated, ex.ResponseBody, ex.ResponseTruncated)
	case ex.TLS != nil:
		t.Error("plain HTTP has a TLS summary")
	}
}

// The opt-in deconfliction marker is sent on every forwarded request, and
// nothing is added when no marker is configured (the default).
func TestDeconflictionMarkerInjected(t *testing.T) {
	t.Parallel()
	var got string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get(DeconflictionHeader)
		_, _ = io.WriteString(w, "ok")
	}))
	defer target.Close()

	run := func(marker string) string {
		got = ""
		p := &Proxy{
			CA: newTestCA(t), MaxBody: 16, DeconflictionMarker: marker,
			Allow: func(string) bool { return true }, Record: func(capture.Exchange) {},
		}
		srv := httptest.NewServer(p)
		defer srv.Close()
		u, _ := url.Parse(srv.URL)
		client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
			Proxy: http.ProxyURL(u), DisableKeepAlives: true,
		}}
		resp, err := client.Get(target.URL + "/x")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return got
	}

	if m := run("H-DECONFLICT-1"); m != "H-DECONFLICT-1" {
		t.Errorf("forwarded request carried marker %q, want H-DECONFLICT-1", m)
	}
	if m := run(""); m != "" {
		t.Errorf("no marker configured, but the forwarded request carried %q", m)
	}
}

// Nothing outside the scope is reached, by HTTP or CONNECT, or recorded.
func TestOutOfScopeIsRefused(t *testing.T) {
	t.Parallel()
	hit := false
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = true }))
	defer target.Close()
	tlsTarget := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = true }))
	defer tlsTarget.Close()
	client, rec := proxied(t, newTestCA(t), "in-scope.example.com", nil)
	if resp, err := client.Get(target.URL); err != nil || resp.StatusCode != http.StatusForbidden {
		if resp != nil {
			resp.Body.Close()
		}
		t.Errorf("plain HTTP outside the scope = %v, %v", resp, err)
	} else {
		resp.Body.Close()
	}
	resp, err := client.Get(tlsTarget.URL)
	if resp != nil {
		resp.Body.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "Forbidden") {
		t.Errorf("CONNECT outside the scope = %v", err)
	}
	if hit || len(rec.all()) != 0 {
		t.Errorf("reached %v, recorded %d", hit, len(rec.all()))
	}
}

// HTTPS through a client that trusts the CA is intercepted and recorded,
// with what the target presented.
func TestInterceptsHTTPS(t *testing.T) {
	t.Parallel()
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "hello over TLS")
	}))
	defer target.Close()
	ca := newTestCA(t)
	trust := x509.NewCertPool()
	trust.AppendCertsFromPEM(ca.CertPEM())
	client, rec := proxied(t, ca, "127.0.0.1", trust)

	resp, err := client.Get(target.URL + "/secret")
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(got) != "hello over TLS" || resp.TLS.PeerCertificates[0].Issuer.CommonName != "test capture CA" {
		t.Fatalf("got %q from a certificate issued by %q", got, resp.TLS.PeerCertificates[0].Issuer.CommonName)
	}
	ex := waitFor(t, rec, 1)[0]
	if !strings.HasPrefix(ex.URL, "https://127.0.0.1:") || !strings.HasSuffix(ex.URL, "/secret") || ex.Status != 200 ||
		ex.TLS == nil || ex.TLS.Verified || ex.Tunnelled {
		t.Errorf("exchange = %+v, tls %+v", ex, ex.TLS)
	}
}

// A client that refuses the interception certificate fails once; its host is
// tunnelled untouched from then on, and recorded as tunnelled.
func TestLearnsToTunnel(t *testing.T) {
	t.Parallel()
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "pinned")
	}))
	defer target.Close()
	pinned := x509.NewCertPool()
	pinned.AddCert(target.Certificate())
	client, rec := proxied(t, newTestCA(t), "127.0.0.1", pinned)

	resp, err := client.Get(target.URL)
	if resp != nil {
		resp.Body.Close()
	}
	if err == nil {
		t.Fatal("a pinning client accepted the interception certificate")
	}
	refused := waitFor(t, rec, 1)[0]
	if !strings.Contains(refused.Error, "refused the interception certificate") || refused.Host != "127.0.0.1" {
		t.Fatalf("refusal = %+v", refused)
	}
	resp, err = client.Get(target.URL)
	if err != nil {
		t.Fatalf("the tunnelled retry: %v", err)
	}
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(got) != "pinned" || !resp.TLS.PeerCertificates[0].Equal(target.Certificate()) {
		t.Fatalf("the tunnel did not reach the target untouched: %q", got)
	}
	tunnelled := waitFor(t, rec, 2)[1]
	if !tunnelled.Tunnelled || tunnelled.Bytes == 0 || tunnelled.Method != "" || tunnelled.ResponseBody != nil {
		t.Errorf("tunnelled = %+v", tunnelled)
	}
}

func TestUpstreamFailuresAreRecorded(t *testing.T) {
	t.Parallel()
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	l.Close()
	client, rec := proxied(t, newTestCA(t), "127.0.0.1", nil)
	if resp, err := client.Get("http://" + addr + "/"); err != nil || resp.StatusCode != http.StatusBadGateway {
		if resp != nil {
			resp.Body.Close()
		}
		t.Errorf("a target that is down = %v, %v", resp, err)
	} else {
		resp.Body.Close()
	}
	if ex := waitFor(t, rec, 1)[0]; ex.Error == "" {
		t.Errorf("exchange = %+v", ex)
	}

	p := &Proxy{Allow: func(string) bool { return true }}
	w := httptest.NewRecorder()
	p.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/not-absolute", nil))
	if w.Code != http.StatusBadRequest {
		t.Errorf("a non-proxy request = %d", w.Code)
	}
}

// A CONNECT names its host with or without a port; one that cannot take
// over the connection is refused.
func TestConnectEdges(t *testing.T) {
	t.Parallel()
	rec := &recorder{}
	p := &Proxy{CA: newTestCA(t), Record: rec.add, Allow: func(string) bool { return true }}
	w := httptest.NewRecorder()
	p.ServeHTTP(w, httptest.NewRequest(http.MethodConnect, "http://127.0.0.1:443", nil))
	if w.Code != http.StatusInternalServerError {
		t.Errorf("a CONNECT that cannot be taken over = %d", w.Code)
	}
	srv := httptest.NewServer(p)
	defer srv.Close()
	conn, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(conn, "CONNECT 192.0.2.10 HTTP/1.1\r\nHost: 192.0.2.10\r\n\r\n")
	reply := make([]byte, 64)
	n, _ := conn.Read(reply)
	conn.Close()
	if !strings.Contains(string(reply[:n]), "200 Connection Established") {
		t.Fatalf("CONNECT without a port = %q", reply[:n])
	}
	if ex := waitFor(t, rec, 1)[0]; ex.Host != "192.0.2.10" || !strings.Contains(ex.Error, "left the tunnel without sending anything") {
		t.Errorf("exchange = %+v", ex)
	}
	if (&oneConn{conn: &net.TCPConn{}}).Addr() != nil {
		t.Log("a listener of no connection has no address")
	}
}

// A tunnelled host whose target is down is recorded as such.
func TestTunnelToATargetThatIsDown(t *testing.T) {
	t.Parallel()
	dials := 0
	p := &Proxy{Record: (&recorder{}).add, Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
		dials++
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}}
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	l.Close()
	rec := &recorder{}
	p.Record = rec.add
	host, port, _ := net.SplitHostPort(addr)
	client, server := net.Pipe()
	go p.pass(&tunnel{conn: server, host: host, port: port, start: time.Now()}, "")
	if ex := waitFor(t, rec, 1)[0]; !ex.Tunnelled || ex.Error == "" || dials != 1 {
		t.Errorf("exchange = %+v, %d dials", ex, dials)
	}
	client.Close()
}

// A body under the cap is kept whole; a target that drops its response
// midway is recorded with what arrived and why it stopped.
func TestShortBodiesAndBrokenResponses(t *testing.T) {
	t.Parallel()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Length", "100")
		_, _ = io.WriteString(w, "partial")
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	}))
	defer target.Close()
	client, rec := proxied(t, newTestCA(t), "127.0.0.1", nil)
	if resp, err := client.Post(target.URL+"/", "text/plain", strings.NewReader("tiny")); err == nil {
		_, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
	}
	ex := waitFor(t, rec, 1)[0]
	switch {
	case string(ex.RequestBody) != "tiny" || ex.RequestTruncated:
		t.Errorf("request body = %q %v", ex.RequestBody, ex.RequestTruncated)
	case !strings.HasPrefix(ex.Error, "response: ") || string(ex.ResponseBody) != "partial":
		t.Errorf("a broken response = %q, %q", ex.Error, ex.ResponseBody)
	}
}

// A TLS summary names the target's certificate and whether it verified;
// a handshake without one still names the version.
func TestSummariseTLS(t *testing.T) {
	t.Parallel()
	if s := summarise(&tls.ConnectionState{Version: tls.VersionTLS13}, "example.test"); s.Version != "TLS 1.3" || s.Subject != "" {
		t.Errorf("no peer certificate = %+v", s)
	}
	leaf, err := newTestCA(t).Leaf("example.test")
	if err != nil {
		t.Fatal(err)
	}
	var peers []*x509.Certificate
	for _, der := range leaf.Certificate {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		peers = append(peers, c)
	}
	s := summarise(&tls.ConnectionState{Version: tls.VersionTLS12, PeerCertificates: peers}, "example.test")
	if s.Subject != "CN=example.test" || !strings.Contains(s.Issuer, "test capture CA") || s.Verified {
		t.Errorf("a chain no system root signs = %+v", s)
	}
}

// A client that verifies only after the handshake, as curl does, finishes it
// and then leaves without a request: that is a refusal too.
func TestLearnsFromAClientThatVerifiesLate(t *testing.T) {
	t.Parallel()
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "late")
	}))
	defer target.Close()
	pinned := x509.NewCertPool()
	pinned.AddCert(target.Certificate())
	client, rec := proxied(t, newTestCA(t), "127.0.0.1", pinned)
	proxyURL, _ := client.Transport.(*http.Transport).Proxy(httptest.NewRequest(http.MethodGet, target.URL, nil))

	conn, err := net.Dial("tcp", proxyURL.Host)
	if err != nil {
		t.Fatal(err)
	}
	host := strings.TrimPrefix(target.URL, "https://")
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", host, host)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		if resp != nil {
			resp.Body.Close()
		}
		t.Fatalf("CONNECT = %v, %v", resp, err)
	}
	resp.Body.Close()
	late := tls.Client(conn, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // this client verifies after the handshake
	if err := late.Handshake(); err != nil {
		t.Fatal(err)
	}
	if _, err := late.ConnectionState().PeerCertificates[0].Verify(x509.VerifyOptions{Roots: pinned}); err == nil {
		t.Fatal("the interception certificate verified against the pinned one")
	}
	late.Close()

	refused := waitFor(t, rec, 1)[0]
	if !strings.Contains(refused.Error, "refused the interception certificate") {
		t.Fatalf("refusal = %+v", refused)
	}
	resp, err = client.Get(target.URL)
	if err != nil {
		t.Fatalf("the tunnelled retry: %v", err)
	}
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(got) != "late" || !waitFor(t, rec, 2)[1].Tunnelled {
		t.Errorf("the retry was not tunnelled: %q", got)
	}
}
