package sandbox

import (
	"encoding/json"
	"net"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"tester-harness/internal/capture"
	"tester-harness/internal/egress"
)

// EgressConfig turns on a per-engagement egress gateway: the sandbox's only
// network is an isolated segment whose one peer is the gateway, which forwards
// only to approved destinations and resolves target names from signed DNS pins.
type EgressConfig struct {
	// Image is the gateway image (Dockerfile.egress).
	Image string
	// AllowHosts are operator-owned names every engagement may reach, such as
	// passive-recon sources. Agents cannot change them.
	AllowHosts []string
	// CaptureCA is the CA a gateway's capture proxy intercepts HTTPS with,
	// for engagements whose policy captures; nil leaves capture off.
	CaptureCA func() (*capture.CA, error)
	// ProxyChain routes outbound connections through an operator-supplied
	// HTTP(S) proxy chain. The gateway runs a chain relay for the sandbox (and
	// the capture proxy chains its own upstream connections when capturing).
	ProxyChain egress.Chain
}

// EgressPolicy is what one engagement's gateway lets its sandbox reach.
type EgressPolicy struct {
	CIDRs         []string
	ExcludedCIDRs []string
	Hosts         []string
	OperatorHosts []string
	DNSPins       []DNSPin
	PinnedIPs     []string
	// Capture runs the capture proxy in the gateway and points the sandbox's
	// HTTP clients at it, trusting its CA.
	Capture bool
}

var (
	hostLabel  = `[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?`
	hostnameRE = regexp.MustCompile(`^` + hostLabel + `(\.` + hostLabel + `)*$`)
	urlHostRE  = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*://([^/?#]+)`)
)

// EgressPolicyFor derives an engagement's gateway policy from its scope, its
// target and the operator's allowed hosts. Every value is validated strictly
// (IPv4 CIDRs, DNS hostnames) because it ends up in the gateway's firewall and
// resolver configuration; anything else is dropped.
//
// Under a client authorization, the scope and the target are kept only where
// the authorization covers them, and an expired one leaves the operator's
// hosts alone.
func EgressPolicyFor(scope Scope, target string, operatorHosts []string) EgressPolicy {
	cidrs, hosts, engagementHosts, passiveHosts, pinnedIPs := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	var pins []DNSPin
	authz := scope.authz
	if authz != nil && authz.expired(time.Now()) {
		scope, target = Scope{}, ""
		authz = nil
	}
	exclusions := scope.appendIPv4Exclusions(nil)
	slices.Sort(exclusions)
	keepCIDR := func(c string) {
		if _, n, err := net.ParseCIDR(c); err == nil && authz.egressAllows(n, "") {
			cidrs[c] = true
		}
	}
	keepHost := func(h string) {
		if authz.egressAllows(nil, h) {
			hosts[h] = true
		}
	}
	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		if m := urlHostRE.FindStringSubmatch(raw); m != nil {
			raw = m[1]
		}
		if i := strings.LastIndex(raw, "@"); i >= 0 {
			raw = raw[i+1:]
		}
		if c, ok := ipv4CIDR(raw); ok {
			keepCIDR(c)
			return
		}
		if h, _, err := net.SplitHostPort(raw); err == nil {
			raw = h
		}
		if c, ok := ipv4CIDR(raw); ok {
			keepCIDR(c)
			return
		}
		h := strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(raw), "*."), ".")
		if hostnameRE.MatchString(h) && strings.Contains(h, ".") {
			keepHost(h)
		}
	}
	for _, c := range scope.CIDRs {
		add(c)
	}
	for _, h := range scope.Hostnames {
		add(h)
	}
	for _, g := range scope.URLGlobs {
		add(g)
	}
	add(target)
	if h := egressHostname(target); h != "" {
		engagementHosts[h] = true
	}
	for _, h := range append(append([]string{}, scope.Hostnames...), scope.URLGlobs...) {
		if name := egressHostname(h); name != "" {
			engagementHosts[name] = true
		}
	}
	if scope.ValidateDNSPins() == nil {
		for _, pin := range scope.DNSPins {
			if !scopeAllowsHost(scope, pin.Hostname) || !authz.egressAllows(nil, pin.Hostname) {
				continue
			}
			add(pin.Hostname)
			engagementHosts[pin.Hostname] = true
			copyPin := DNSPin{Hostname: pin.Hostname, IPs: append([]string(nil), pin.IPs...)}
			sort.Strings(copyPin.IPs)
			pins = append(pins, copyPin)
			for _, ip := range pin.IPs {
				if !scopeDeniesIP(scope, ip) && !authz.egressDeniesIP(ip) {
					pinnedIPs[ip] = true
				}
			}
		}
	}
	authz = nil
	for _, h := range operatorHosts {
		candidate := egressHostname(h)
		add(h)
		if candidate != "" && !engagementHosts[candidate] && !scopeAllowsHost(scope, candidate) {
			passiveHosts[candidate] = true
		}
	}
	sort.Slice(pins, func(i, j int) bool { return pins[i].Hostname < pins[j].Hostname })
	return EgressPolicy{CIDRs: sortedKeys(cidrs), ExcludedCIDRs: slices.Compact(exclusions),
		Hosts: sortedKeys(hosts), OperatorHosts: sortedKeys(passiveHosts),
		DNSPins: pins, PinnedIPs: sortedKeys(pinnedIPs)}
}

func (s Scope) appendIPv4Exclusions(dst []string) []string {
	if s.Deny != nil {
		for _, raw := range s.Deny.CIDRs {
			if cidr, ok := ipv4CIDR(strings.TrimSpace(raw)); ok {
				dst = append(dst, cidr)
			}
		}
		for _, raw := range s.Deny.Hostnames {
			if ip := net.ParseIP(scopeHost(raw)); ip.To4() != nil {
				dst = append(dst, ip.String()+"/32")
			}
		}
	}
	if s.authz != nil && s.authz.Scope != nil {
		dst = s.authz.Scope.Scope().appendIPv4Exclusions(dst)
	}
	for _, inner := range s.and {
		dst = inner.appendIPv4Exclusions(dst)
	}
	return dst
}

func egressHostname(raw string) string {
	raw = strings.TrimSpace(raw)
	if m := urlHostRE.FindStringSubmatch(raw); m != nil {
		raw = m[1]
	}
	if i := strings.LastIndex(raw, "@"); i >= 0 {
		raw = raw[i+1:]
	}
	if _, ok := ipv4CIDR(raw); ok {
		return ""
	}
	if h, _, err := net.SplitHostPort(raw); err == nil {
		raw = h
	}
	if _, ok := ipv4CIDR(raw); ok {
		return ""
	}
	h := strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(raw), "*."), ".")
	if hostnameRE.MatchString(h) && strings.Contains(h, ".") {
		return h
	}
	return ""
}

func (a *AuthorizationRef) egressDeniesIP(rawIP string) bool {
	if a == nil || a.Scope == nil {
		return false
	}
	return scopeDeniesIP(a.Scope.Scope(), rawIP)
}

func formatDNSPins(pins []DNSPin) string {
	items := make([]string, 0, len(pins))
	for _, pin := range pins {
		items = append(items, pin.Hostname+"="+strings.Join(pin.IPs, ","))
	}
	return strings.Join(items, ";")
}

// ipv4CIDR canonicalises an IPv4 address or CIDR; IPv6 is not forwarded.
func ipv4CIDR(s string) (string, bool) {
	if ip := net.ParseIP(s); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return v4.String() + "/32", true
		}
		return "", false
	}
	_, n, err := net.ParseCIDR(s)
	if err != nil || n.IP.To4() == nil {
		return "", false
	}
	return n.String(), true
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// parseNftSetElems extracts the addresses from `nft -j list set` output.
func parseNftSetElems(raw []byte) []string {
	var doc struct {
		Nftables []struct {
			Set *struct {
				Elem []json.RawMessage `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return nil
	}
	var out []string
	for _, item := range doc.Nftables {
		if item.Set == nil {
			continue
		}
		for _, e := range item.Set.Elem {
			var s string
			if json.Unmarshal(e, &s) == nil {
				out = append(out, s)
				continue
			}
			var wrapped struct {
				Elem struct {
					Val string `json:"val"`
				} `json:"elem"`
			}
			if json.Unmarshal(e, &wrapped) == nil && wrapped.Elem.Val != "" {
				out = append(out, wrapped.Elem.Val)
			}
		}
	}
	return out
}
