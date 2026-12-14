// Package egress is the only way the harness process opens an outbound
// connection. Every client is made for a named policy, and the policy is
// checked twice: against the URL before a request is sent, and against the
// address actually being connected to, so a name that resolves (or later
// re-resolves) somewhere it should not is refused at connect time.
//
// Tools running in the sandbox are not covered here; their traffic goes
// through the sandbox egress gateway.
package egress

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"syscall"
	"time"
)

// Policy names what a client may reach.
type Policy string

const (
	// Infra reaches one operator-configured endpoint: a SIEM, an alert
	// target, an embeddings server. Private addresses are allowed (such
	// endpoints are usually internal); redirects are not followed.
	Infra Policy = "infra"
	// Feed reaches public services on a fixed allow-list (OSINT APIs and
	// reference-data feeds), over https, at public addresses only.
	Feed Policy = "feed"
)

// UserAgent is the one User-Agent the harness sends on its own requests,
// followed by "/" and the client's purpose. Nothing else sets it.
const UserAgent = "tester-harness"

// DefaultFeedHosts are the public services the Feed policy reaches: the OSINT
// API and the keyless CVE/exploitation-intelligence feeds the background
// worker pulls. The list is process-wide and shared with the OSINT client, so
// every Feed caller may reach every host here. storage.googleapis.com is a
// broad host; that the feed worker requests only the fixed, code-defined OSV
// export URLs by read-only GET is a property of its call sites today, not a
// limit the governor enforces.
var DefaultFeedHosts = []string{"api.shodan.io", "www.cisa.gov", "epss.cyentia.com", "storage.googleapis.com"}

// Config is the process-wide egress setup, made once at startup.
type Config struct {
	// FeedHosts are added to DefaultFeedHosts.
	FeedHosts []string
	// OnDenied is told about every refusal.
	OnDenied func(Denial)
	// Proxies is the operator-supplied HTTP(S) proxy chain every outbound
	// client tunnels through when set.
	Proxies Chain
}

// Governor makes the harness's outbound clients. A nil Governor is usable
// and applies the defaults.
type Governor struct {
	feed     map[string]bool
	onDenied func(Denial)
	proxies  Chain
}

// New returns a Governor for cfg.
func New(cfg Config) *Governor {
	g := &Governor{feed: map[string]bool{}, onDenied: cfg.OnDenied, proxies: cfg.Proxies}
	for _, h := range append(append([]string{}, DefaultFeedHosts...), cfg.FeedHosts...) {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			g.feed[h] = true
		}
	}
	return g
}

// FeedHosts lists the hostnames the Feed policy reaches.
func (g *Governor) FeedHosts() []string {
	if g == nil {
		return append([]string{}, DefaultFeedHosts...)
	}
	out := make([]string, 0, len(g.feed))
	for h := range g.feed {
		out = append(out, h)
	}
	return out
}

func (g *Governor) isFeedHost(host string) bool {
	host = strings.ToLower(host)
	if g == nil {
		return slices.Contains(DefaultFeedHosts, host)
	}
	return g.feed[host]
}

// Denial is a refused destination.
type Denial struct {
	Policy Policy
	// Host is the requested host, Address the resolved address when the
	// refusal happened at connect time.
	Host, Address string
	Reason        string
}

func (d *Denial) Error() string {
	where := d.Host
	if d.Address != "" {
		where += " (" + d.Address + ")"
	}
	return fmt.Sprintf("egress %s: %s refused: %s", d.Policy, where, d.Reason)
}

// report tells the observer about a denial found in err, filling in the
// requested host, and returns err.
func (g *Governor) report(err error, host string) error {
	var d *Denial
	if !errors.As(err, &d) {
		return err
	}
	if d.Host == "" {
		d.Host = host
	}
	if g != nil && g.onDenied != nil {
		g.onDenied(*d)
	}
	return err
}

// Option adjusts one client.
type Option func(*clientOptions)

type clientOptions struct {
	timeout    time.Duration
	purpose    string
	trust      string
	skipVerify bool
	also       []string
}

// Timeout bounds the whole request; the default is 30 seconds.
func Timeout(d time.Duration) Option { return func(o *clientOptions) { o.timeout = d } }

// Purpose names the client in the User-Agent: "tester-harness/<purpose>".
func Purpose(p string) Option { return func(o *clientOptions) { o.purpose = p } }

// TrustPEM makes the given CA certificates the only roots the client trusts.
// An empty bundle keeps the system roots.
func TrustPEM(pem string) Option { return func(o *clientOptions) { o.trust = pem } }

// SkipVerify turns off certificate verification for an Infra endpoint whose
// operator chose that explicitly (a SIEM with the self-signed certificate it
// ships with). It is the only way certificate checks are skipped in the
// harness process, and it never applies to Feed.
func SkipVerify(skip bool) Option { return func(o *clientOptions) { o.skipVerify = skip } }

// AlsoPinned lets an Infra client reach a second configured endpoint of the
// same service (a SIEM's manager and its indexer).
func AlsoPinned(endpoint string) Option {
	return func(o *clientOptions) { o.also = append(o.also, endpoint) }
}

func options(opts []Option) (clientOptions, *tls.Config, error) {
	o := clientOptions{timeout: 30 * time.Second}
	for _, opt := range opts {
		opt(&o)
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if strings.TrimSpace(o.trust) != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(o.trust)) {
			return o, nil, errors.New("egress: the trusted CA bundle holds no PEM certificate")
		}
		tlsCfg.RootCAs = pool
	}
	tlsCfg.InsecureSkipVerify = o.skipVerify //nolint:gosec // explicit operator opt-in, Infra only; see SkipVerify
	return o, tlsCfg, nil
}

// InfraClient returns a client pinned to endpoint's scheme, host and port
// (and to any AlsoPinned endpoint).
func (g *Governor) InfraClient(endpoint string, opts ...Option) (*http.Client, error) {
	o, _, _ := options(opts)
	pins := map[string]bool{}
	for _, ep := range append([]string{endpoint}, o.also...) {
		u, err := url.Parse(strings.TrimSpace(ep))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			return nil, fmt.Errorf("egress: infra endpoint %q is not an http(s) URL with a host", ep)
		}
		pins[u.Scheme+"://"+hostPort(u)] = true
	}
	return g.client(Infra, opts, func(r *url.URL) string {
		if !pins[r.Scheme+"://"+hostPort(r)] {
			return "not a configured endpoint of this client"
		}
		return ""
	})
}

// FeedClient returns a client for the public services on the allow-list.
// Public services are always verified against the system roots: TrustPEM and
// SkipVerify do not apply.
func (g *Governor) FeedClient(opts ...Option) *http.Client {
	c, _ := g.client(Feed, append(opts, TrustPEM(""), SkipVerify(false)), func(r *url.URL) string {
		switch {
		case r.Scheme != "https":
			return "feeds are fetched over https only"
		case !g.isFeedHost(r.Hostname()):
			return "not on the feed allow-list"
		}
		return ""
	})
	return c
}

func (g *Governor) client(p Policy, opts []Option, allowURL func(*url.URL) string) (*http.Client, error) {
	o, tlsCfg, err := options(opts)
	if err != nil {
		return nil, err
	}
	ua := UserAgent
	if o.purpose != "" {
		ua += "/" + o.purpose
	}
	dialContext := dialer(p, o.timeout).DialContext
	if g != nil && g.proxies.Enabled() {
		// Operator-supplied proxy chain: every connection is tunnelled to
		// the target through each hop in order.
		base := &net.Dialer{Timeout: o.timeout}
		dialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := g.proxies.DialContext(ctx, network, addr, base)
			if err != nil {
				host, _, _ := net.SplitHostPort(addr)
				return nil, &Denial{Policy: p, Host: host, Reason: "operator proxy chain: " + err.Error()}
			}
			return conn, nil
		}
	}
	transport := &http.Transport{
		// Environment proxy variables are deliberately ignored.
		Proxy:               nil,
		DialContext:         dialContext,
		TLSClientConfig:     tlsCfg,
		TLSHandshakeTimeout: 10 * time.Second,
		MaxIdleConns:        10,
		IdleConnTimeout:     90 * time.Second,
	}
	check := func(r *url.URL) error {
		if why := allowURL(r); why != "" {
			return &Denial{Policy: p, Host: r.Host, Reason: why}
		}
		return nil
	}
	return &http.Client{
		Timeout:   o.timeout,
		Transport: &guard{g: g, next: transport, check: check, ua: ua},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if p == Infra {
				return http.ErrUseLastResponse
			}
			if len(via) >= 5 {
				return errors.New("egress: too many redirects")
			}
			return g.report(check(req.URL), req.URL.Host)
		},
	}, nil
}

// guard checks each request against the policy and sets the User-Agent.
type guard struct {
	g     *Governor
	next  http.RoundTripper
	check func(*url.URL) error
	ua    string
}

func (t *guard) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := t.check(req.URL); err != nil {
		return nil, t.g.report(err, req.URL.Host)
	}
	req = req.Clone(req.Context())
	req.Header.Set("User-Agent", t.ua)
	resp, err := t.next.RoundTrip(req)
	if err != nil {
		return nil, t.g.report(err, req.URL.Host)
	}
	return resp, nil
}

// DialContext connects to a configured non-HTTP endpoint (a syslog
// collector) under the Infra policy.
func (g *Governor) DialContext(ctx context.Context, network, address string, timeout time.Duration) (net.Conn, error) {
	conn, err := dialer(Infra, timeout).DialContext(ctx, network, address)
	if err != nil {
		host, _, _ := net.SplitHostPort(address)
		return nil, g.report(err, host)
	}
	return conn, nil
}

func dialer(p Policy, timeout time.Duration) *net.Dialer {
	return &net.Dialer{
		Timeout: timeout,
		Control: func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return &Denial{Policy: p, Address: address, Reason: "unparseable address"}
			}
			if why := refusal(p, ap.Addr()); why != "" {
				return &Denial{Policy: p, Address: ap.Addr().String(), Reason: why}
			}
			return nil
		},
	}
}

// Cloud metadata services reachable outside the link-local range.
var metadataAddrs = map[netip.Addr]bool{
	netip.MustParseAddr("fd00:ec2::254"):   true,
	netip.MustParseAddr("100.100.100.200"): true,
}

// Ranges that are neither private nor public: shared address space,
// benchmarking, and the documentation prefixes.
var nonPublic = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("2001:db8::/32"),
}

// refusal says why policy p may not connect to a, or "" if it may.
func refusal(p Policy, a netip.Addr) string {
	a = a.Unmap()
	switch {
	case !a.IsValid() || a.IsUnspecified():
		return "unspecified address"
	case a.IsLinkLocalUnicast() || metadataAddrs[a]:
		return "link-local or cloud metadata address"
	case a.IsMulticast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
		return "multicast or broadcast address"
	case p == Infra:
		return ""
	case a.IsLoopback() || a.IsPrivate():
		return "private or loopback address"
	}
	for _, pre := range nonPublic {
		if pre.Contains(a) {
			return "not a public address"
		}
	}
	if !a.IsGlobalUnicast() {
		return "not a public address"
	}
	return ""
}

func hostPort(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	return net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}
