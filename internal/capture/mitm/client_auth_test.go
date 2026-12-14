package mitm

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// clientCertTarget is a TLS target that asks each client for a certificate
// signed by ca: as a requirement, or as a request it does without.
func clientCertTarget(t *testing.T, auth tls.ClientAuthType, ca *x509.CertPool) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		who := "anonymous"
		if len(r.TLS.PeerCertificates) > 0 {
			who = r.TLS.PeerCertificates[0].Subject.CommonName
		}
		_, _ = io.WriteString(w, "hello "+who)
	}))
	srv.TLS = &tls.Config{ClientAuth: auth, ClientCAs: ca}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// clientCert is a self-signed client certificate for name, and the pool that
// trusts it.
func clientCert(t *testing.T, name string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

// A target that asks for a client certificate is passed through on the
// first call, since the proxy could never present the client's: the client
// reaches it with its own certificate, and the tunnel says why it was not
// intercepted. Another port on the same host is still intercepted.
func TestPassesThroughATargetThatAsksForAClientCert(t *testing.T) {
	t.Parallel()
	leaf, clientPool := clientCert(t, "operator")
	mtls := clientCertTarget(t, tls.RequireAndVerifyClientCert, clientPool)
	optional := clientCertTarget(t, tls.RequestClientCert, nil)
	plain := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "plain") }))
	defer plain.Close()
	ca := newTestCA(t)
	rec := &recorder{}
	srv := httptest.NewServer(&Proxy{CA: ca, MaxBody: 1 << 10, Record: rec.add, Allow: func(string) bool { return true }})
	defer srv.Close()
	proxy, _ := url.Parse(srv.URL)

	// The client trusts the passed-through targets' own certificates, and
	// the capture CA for what is intercepted.
	trust := x509.NewCertPool()
	trust.AddCert(mtls.Certificate())
	trust.AddCert(optional.Certificate())
	trust.AppendCertsFromPEM(ca.CertPEM())
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{RootCAs: trust, Certificates: []tls.Certificate{leaf}}}}

	get := func(url string) string {
		t.Helper()
		resp, err := client.Get(url)
		if err != nil {
			t.Fatalf("GET %s: %v", url, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	for range 2 {
		if got := get(mtls.URL); got != "hello operator" {
			t.Errorf("the mTLS target answered %q", got)
		}
	}
	if got := get(optional.URL); got != "hello operator" {
		t.Errorf("the target that only requests a certificate answered %q", got)
	}
	if got := get(plain.URL); got != "plain" {
		t.Errorf("the plain TLS target answered %q", got)
	}
	got := waitFor(t, rec, 4)
	for _, ex := range got[:3] {
		if !ex.Tunnelled || ex.Bytes == 0 || !strings.Contains(ex.Error, "requests a client certificate") {
			t.Errorf("a client-cert target was recorded as %+v", ex)
		}
	}
	if ex := got[3]; ex.Tunnelled || ex.Status != 200 {
		t.Errorf("the plain TLS target on the same host was not intercepted: %+v", ex)
	}
}

// A target that cannot be reached is asked again next time, and a pass
// through to it says why it failed.
func TestAsksAgainWhenTheTargetIsDown(t *testing.T) {
	t.Parallel()
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	l.Close()
	host, port, _ := net.SplitHostPort(addr)
	p := &Proxy{}
	tun := &tunnel{host: host, port: port}
	if p.asksClientCert(tun, nil) {
		t.Error("a target that is down asks for a certificate")
	}
	if _, ok := p.clientAuth.Load(addr); ok {
		t.Error("the answer of a target that is down was kept")
	}
	rec := &recorder{}
	p.Record = rec.add
	client, server := net.Pipe()
	defer client.Close()
	go p.pass(&tunnel{conn: server, host: host, port: port, start: time.Now()}, "why")
	if ex := waitFor(t, rec, 1)[0]; !strings.HasPrefix(ex.Error, "why: ") {
		t.Errorf("exchange = %+v", ex)
	}

	// A target that answers, but not with TLS, is asked again too.
	notTLS, _ := net.Listen("tcp", "127.0.0.1:0")
	defer notTLS.Close()
	go func() {
		if c, err := notTLS.Accept(); err == nil {
			_, _ = io.WriteString(c, "SSH-2.0-x\r\n")
			_ = c.Close()
		}
	}()
	host, port, _ = net.SplitHostPort(notTLS.Addr().String())
	if p.asksClientCert(&tunnel{host: host, port: port}, &tls.ClientHelloInfo{ServerName: "svc.example.test"}) {
		t.Error("a target that does not speak TLS asks for a certificate")
	}
	if _, ok := p.clientAuth.Load(notTLS.Addr().String()); ok {
		t.Error("the answer of a target that does not speak TLS was kept")
	}
}
