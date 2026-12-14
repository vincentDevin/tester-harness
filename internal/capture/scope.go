package capture

import (
	"fmt"
	"net/netip"
	"strings"
)

// Scope is what an egress gateway lets its sandbox reach, as the proxy
// checks it: IPv4 networks, and names together with their subdomains (the
// names the gateway's resolver answers for).
type Scope struct {
	Nets  []netip.Prefix
	Hosts []string
}

// ParseScope reads the gateway's comma-separated networks and names.
func ParseScope(cidrs, hosts string) (Scope, error) {
	var s Scope
	for c := range strings.SplitSeq(cidrs, ",") {
		if c = strings.TrimSpace(c); c == "" {
			continue
		}
		p, err := netip.ParsePrefix(c)
		if err != nil || !p.Addr().Is4() {
			return Scope{}, fmt.Errorf("capture: %q is not an IPv4 network", c)
		}
		s.Nets = append(s.Nets, p.Masked())
	}
	for h := range strings.SplitSeq(hosts, ",") {
		if h = strings.Trim(strings.ToLower(strings.TrimSpace(h)), "."); h != "" {
			s.Hosts = append(s.Hosts, h)
		}
	}
	return s, nil
}

// Allows says whether host, an address or a name, is in the scope. An
// address must be in one of the networks: a name's address is reached only
// through the name.
func (s Scope) Allows(host string) bool {
	if a, err := netip.ParseAddr(host); err == nil {
		a = a.Unmap()
		for _, p := range s.Nets {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	for _, h := range s.Hosts {
		if host == h || strings.HasSuffix(host, "."+h) {
			return true
		}
	}
	return false
}
