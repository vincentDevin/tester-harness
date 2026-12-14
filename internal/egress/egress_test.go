package egress

import (
	"context"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRefusal(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		addr       string
		infra, pub bool // allowed under Infra, under Feed
	}{
		{"93.184.215.14", true, true},
		{"2606:2800:21f:cb07::1", true, true},
		{"10.1.2.3", true, false},
		{"10.200.0.1", true, false},
		{"172.16.0.1", true, false},
		{"127.0.0.1", true, false},
		{"::1", true, false},
		{"fc00::1", true, false},
		{"100.64.0.1", true, false},
		{"198.18.0.1", true, false},
		{"192.0.2.10", true, false},
		{"2001:db8::1", true, false},
		{"169.254.169.254", false, false},
		{"fe80::1", false, false},
		{"fd00:ec2::254", false, false},
		{"100.100.100.200", false, false},
		{"0.0.0.0", false, false},
		{"::", false, false},
		{"224.0.0.1", false, false},
		{"255.255.255.255", false, false},
		{"::ffff:169.254.169.254", false, false},
		{"::ffff:10.0.0.1", true, false},
	} {
		a := netip.MustParseAddr(c.addr)
		if got := refusal(Infra, a) == ""; got != c.infra {
			t.Errorf("infra %s allowed = %v, want %v (%s)", c.addr, got, c.infra, refusal(Infra, a))
		}
		if got := refusal(Feed, a) == ""; got != c.pub {
			t.Errorf("feed %s allowed = %v, want %v (%s)", c.addr, got, c.pub, refusal(Feed, a))
		}
	}
	if refusal(Infra, netip.Addr{}) == "" {
		t.Error("the zero address must be refused")
	}
}

type denials struct {
	mu  sync.Mutex
	got []Denial
}

func (d *denials) record(x Denial) { d.mu.Lock(); defer d.mu.Unlock(); d.got = append(d.got, x) }
func (d *denials) last() Denial {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.got) == 0 {
		return Denial{}
	}
	return d.got[len(d.got)-1]
}
func (d *denials) count() int { d.mu.Lock(); defer d.mu.Unlock(); return len(d.got) }

func governor(t *testing.T, feed ...string) (*Governor, *denials) {
	t.Helper()
	d := &denials{}
	return New(Config{FeedHosts: feed, OnDenied: d.record}), d
}

func TestInfraClientIsPinnedAndNamesItself(t *testing.T) {
	t.Parallel()
	var ua string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ua = r.Header.Get("User-Agent")
		if r.URL.Path == "/hop" {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	g, d := governor(t)

	c, err := g.InfraClient(srv.URL+"/base", Purpose("alerts"), Timeout(5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/in", nil)
	req.Header.Set("User-Agent", "spoofed")
	resp, err := c.Do(req)
	if err != nil || resp.StatusCode != http.StatusNoContent {
		t.Fatalf("pinned request = %v %v", resp, err)
	}
	resp.Body.Close()
	if ua != "tester-harness/alerts" {
		t.Errorf("User-Agent = %q, want the harness's own", ua)
	}

	resp, err = c.Get(srv.URL + "/hop")
	if err != nil || resp.StatusCode != http.StatusFound {
		t.Fatalf("an infra redirect must be returned, not followed: %v %v", resp, err)
	}
	resp.Body.Close()

	other := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	resp, err = c.Get(other + "/in")
	if resp != nil {
		resp.Body.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "not a configured endpoint") {
		t.Errorf("a request off the pinned endpoint must be refused, got %v", err)
	}
	if got := d.last(); got.Policy != Infra || got.Address != "" || !strings.Contains(got.Host, "localhost") {
		t.Errorf("denial = %+v", got)
	}
}

func TestInfraRefusesMetadataAtConnect(t *testing.T) {
	t.Parallel()
	g, d := governor(t)
	c, err := g.InfraClient("http://169.254.169.254/latest/meta-data", Timeout(2*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Get("http://169.254.169.254/latest/meta-data")
	if resp != nil {
		resp.Body.Close()
	}
	var den *Denial
	if !errors.As(err, &den) {
		t.Fatalf("a metadata address must be refused at connect, got %v", err)
	}
	if got := d.last(); got.Address != "169.254.169.254" || got.Host != "169.254.169.254" || d.count() != 1 {
		t.Errorf("denial = %+v (%d reported)", got, d.count())
	}
}

func TestInfraEndpointMustBeHTTP(t *testing.T) {
	t.Parallel()
	for _, ep := range []string{"", "ftp://siem.example.com", "https://", "::bad"} {
		if _, err := (*Governor)(nil).InfraClient(ep); err == nil {
			t.Errorf("InfraClient(%q) must fail", ep)
		}
		if _, err := (*Governor)(nil).InfraClient("https://siem.example.com", AlsoPinned(ep)); err == nil {
			t.Errorf("AlsoPinned(%q) must fail", ep)
		}
	}
}

func TestInfraClientAlsoPinned(t *testing.T) {
	t.Parallel()
	a := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	b := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(a.Close)
	t.Cleanup(b.Close)
	c, err := (*Governor)(nil).InfraClient(a.URL+"/manager", AlsoPinned(b.URL+"/indexer"))
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{a.URL + "/x", b.URL + "/y"} {
		resp, err := c.Get(u)
		if err != nil {
			t.Fatalf("GET %s = %v", u, err)
		}
		resp.Body.Close()
	}
}

func TestFeedClient(t *testing.T) {
	t.Parallel()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(srv.Close)
	g, d := governor(t, " LocalHost ")
	c := g.FeedClient(Purpose("osint"))

	for url, why := range map[string]string{
		"http://api.shodan.io/x":    "https only",
		"https://evil.example.com/": "not on the feed allow-list",
	} {
		resp, err := c.Get(url)
		if resp != nil {
			resp.Body.Close()
		}
		if err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("GET %s = %v, want %q", url, err, why)
		}
	}
	// An allow-listed name that resolves to a private address is refused at
	// connect, before any TLS.
	local := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	resp, err := c.Get(local)
	if resp != nil {
		resp.Body.Close()
	}
	if got := d.last(); err == nil || got.Policy != Feed || !strings.Contains(got.Reason, "private or loopback") {
		t.Errorf("feed to loopback = %v, denial %+v", err, got)
	}
	if hosts := g.FeedHosts(); !slices.Contains(hosts, "localhost") || !slices.Contains(hosts, "api.shodan.io") {
		t.Errorf("feed hosts = %v", hosts)
	}
}

func TestFeedRedirectsAreRechecked(t *testing.T) {
	t.Parallel()
	g, d := governor(t)
	c := g.FeedClient()
	req, _ := http.NewRequest(http.MethodGet, "https://evil.example.com/", nil)
	if err := c.CheckRedirect(req, []*http.Request{{}}); err == nil || d.count() != 1 {
		t.Errorf("a redirect off the allow-list must be refused and reported: %v", err)
	}
	ok, _ := http.NewRequest(http.MethodGet, "https://api.shodan.io/next", nil)
	if err := c.CheckRedirect(ok, []*http.Request{{}}); err != nil {
		t.Errorf("an allow-listed redirect = %v", err)
	}
	if err := c.CheckRedirect(ok, make([]*http.Request, 5)); err == nil {
		t.Error("redirect chains must be bounded")
	}
}

func TestTrustPEM(t *testing.T) {
	t.Parallel()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(srv.Close)
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	var g *Governor

	pinned, err := g.InfraClient(srv.URL, TrustPEM(ca))
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := pinned.Get(srv.URL); err != nil {
		t.Errorf("a client trusting the server's CA = %v", err)
	} else {
		resp.Body.Close()
	}
	plain, _ := g.InfraClient(srv.URL)
	resp, err := plain.Get(srv.URL)
	if resp != nil {
		resp.Body.Close()
	}
	if err == nil {
		t.Error("without the CA the server must not be trusted")
	}
	if _, err := g.InfraClient(srv.URL, TrustPEM("not pem")); err == nil {
		t.Error("an invalid CA bundle must be refused")
	}
	skip, _ := g.InfraClient(srv.URL, SkipVerify(true))
	if resp, err := skip.Get(srv.URL); err != nil {
		t.Errorf("an explicit skip must reach the self-signed endpoint: %v", err)
	} else {
		resp.Body.Close()
	}
	feed := New(Config{FeedHosts: []string{"localhost"}}).FeedClient(SkipVerify(true), TrustPEM(ca))
	if tr := feed.Transport.(*guard).next.(*http.Transport).TLSClientConfig; tr.InsecureSkipVerify || tr.RootCAs != nil {
		t.Error("a feed client must ignore SkipVerify and TrustPEM")
	}
}

func TestDialContext(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	g, d := governor(t)
	conn, err := g.DialContext(context.Background(), "tcp", ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("dial a configured collector = %v", err)
	}
	conn.Close()
	if _, err := g.DialContext(context.Background(), "udp", "169.254.169.254:514", time.Second); err == nil {
		t.Error("a metadata address must be refused")
	}
	if got := d.last(); got.Host != "169.254.169.254" || got.Address != "169.254.169.254" {
		t.Errorf("denial = %+v", got)
	}
}

func TestNilGovernorDefaults(t *testing.T) {
	t.Parallel()
	var g *Governor
	if !slices.Equal(g.FeedHosts(), DefaultFeedHosts) || !g.isFeedHost("API.SHODAN.IO") || g.isFeedHost("evil.example.com") {
		t.Error("a nil governor must apply the default feed hosts")
	}
	d := &Denial{Policy: Feed, Host: "x.example.com", Address: "10.0.0.1", Reason: "private"}
	if err := g.report(d, ""); !errors.Is(err, d) || d.Error() != "egress feed: x.example.com (10.0.0.1) refused: private" {
		t.Errorf("report/Error = %v", err)
	}
	if plain := errors.New("boom"); g.report(plain, "h") != plain {
		t.Error("report must pass other errors through")
	}
}
