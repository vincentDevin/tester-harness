package sandbox

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

// TargetScope is where a client authorization lets testing reach: the target
// part of a Scope, its allow-list and carve-outs. How testing proceeds
// (windows, rates, approvals) belongs to the Rules of Engagement.
type TargetScope struct {
	CIDRs     []string `json:"cidrs,omitempty"`
	Hostnames []string `json:"hostnames,omitempty"`
	URLGlobs  []string `json:"url_globs,omitempty"`
	// Tenants select the org/project on a shared API host, where a flat
	// host/CIDR scope cannot say "this tenant only".
	Tenants []string `json:"tenants,omitempty"`
	Deny    *Targets `json:"deny,omitempty"`
}

// DNSPin is an operator-signed mapping from one exact hostname to the IPv4
// addresses the egress gateway may reach for it. Wildcards are deliberately
// represented in the scope, not in a pin: each concrete host is reviewed.
type DNSPin struct {
	Hostname string   `json:"hostname"`
	IPs      []string `json:"ips"`
}

const (
	maxDNSPins   = 256
	maxDNSPinIPs = 8
	maxPinnedIPs = 256
	maxTenants   = 50
)

var tenantRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

// ValidateTenants validates the tenant/org/project selectors in a scope.
func ValidateTenants(tenants []string) error {
	if len(tenants) > maxTenants {
		return fmt.Errorf("at most %d tenants", maxTenants)
	}
	seen := map[string]bool{}
	for i, t := range tenants {
		if t != strings.TrimSpace(t) || !tenantRE.MatchString(t) {
			return fmt.Errorf("tenants[%d] %q must be a lower-case tenant/org/project selector ([a-z0-9][a-z0-9._-]{0,62})", i, t)
		}
		if seen[t] {
			return fmt.Errorf("tenants[%d] %q is duplicated", i, t)
		}
		seen[t] = true
	}
	return nil
}

// ValidateDNSPins checks the signed hostname-to-address bindings without
// resolving a name. A DNS answer outside the signed set cannot grant egress.
func (s Scope) ValidateDNSPins() error {
	if len(s.DNSPins) > maxDNSPins {
		return fmt.Errorf("at most %d DNS pins", maxDNSPins)
	}
	seenHosts := make(map[string]bool, len(s.DNSPins))
	seenIPs := make(map[string]bool)
	for i, pin := range s.DNSPins {
		host := strings.TrimSpace(pin.Hostname)
		if host == "" || len(host) > 253 || host != strings.ToLower(host) || strings.HasSuffix(host, ".") ||
			net.ParseIP(host) != nil || !strings.Contains(host, ".") || !hostnameRE.MatchString(host) {
			return fmt.Errorf("dns_pins[%d].hostname must be a lower-case, exact DNS hostname", i)
		}
		if seenHosts[host] {
			return fmt.Errorf("dns_pins[%d].hostname %q is duplicated", i, host)
		}
		seenHosts[host] = true
		if !scopeAllowsHost(s, host) {
			return fmt.Errorf("dns_pins[%d].hostname %q is outside the scope or is denied", i, host)
		}
		if len(pin.IPs) == 0 || len(pin.IPs) > maxDNSPinIPs {
			return fmt.Errorf("dns_pins[%d].ips must contain 1 to %d IPv4 addresses", i, maxDNSPinIPs)
		}
		seenPinIPs := map[string]bool{}
		for j, raw := range pin.IPs {
			ip := net.ParseIP(strings.TrimSpace(raw))
			if ip == nil || ip.To4() == nil || raw != ip.To4().String() {
				return fmt.Errorf("dns_pins[%d].ips[%d] must be a canonical IPv4 address", i, j)
			}
			canonical := ip.To4().String()
			if seenPinIPs[canonical] {
				return fmt.Errorf("dns_pins[%d].ips contains duplicate address %q", i, canonical)
			}
			seenPinIPs[canonical] = true
			if scopeDeniesIP(s, canonical) {
				return fmt.Errorf("dns_pins[%d].ips[%d] %q is explicitly denied", i, j, canonical)
			}
			seenIPs[canonical] = true
			if len(seenIPs) > maxPinnedIPs {
				return fmt.Errorf("at most %d unique pinned IPv4 addresses", maxPinnedIPs)
			}
		}
	}
	return nil
}

func scopeAllowsHost(s Scope, host string) bool {
	if s.IsEmpty() {
		return false
	}
	allowed, bad := parseCIDRs(s.CIDRs)
	if bad != "" || (!hostMatches(host, s.Hostnames, allowed) && !urlGlobAllowsHost(host, s.URLGlobs)) {
		return false
	}
	if s.Deny != nil && s.matchDeny(*s.Deny, []string{host}).Rule != "" {
		return false
	}
	if s.authz != nil {
		if s.authz.expired(time.Now()) || (s.authz.Scope != nil && !targetScopeAllowsHost(*s.authz.Scope, host)) {
			return false
		}
	}
	for _, inner := range s.and {
		if !scopeAllowsHost(inner, host) {
			return false
		}
	}
	return true
}

func targetScopeAllowsHost(s TargetScope, host string) bool {
	return scopeAllowsHost(s.Scope(), host)
}

func urlGlobAllowsHost(host string, globs []string) bool {
	for _, glob := range globs {
		if candidate := globHost(strings.TrimSpace(glob)); candidate != "" && strings.EqualFold(candidate, host) {
			return true
		}
	}
	return false
}

func scopeDeniesIP(s Scope, rawIP string) bool {
	if s.Deny != nil && s.matchDeny(*s.Deny, []string{rawIP}).Rule != "" {
		return true
	}
	if s.authz != nil && s.authz.Scope != nil && scopeDeniesIP(s.authz.Scope.Scope(), rawIP) {
		return true
	}
	for _, inner := range s.and {
		if scopeDeniesIP(inner, rawIP) {
			return true
		}
	}
	return false
}

// ParseTargetScope strictly decodes an authorization's scope. Unknown fields,
// policy clauses among them, are refused, and it must allow something.
func ParseTargetScope(raw []byte) (TargetScope, error) {
	var t TargetScope
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&t); err != nil {
		return TargetScope{}, fmt.Errorf("authorization scope: %w", err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return TargetScope{}, errors.New("authorization scope: trailing data")
	}
	if len(t.CIDRs) == 0 && len(t.Hostnames) == 0 && len(t.URLGlobs) == 0 {
		return TargetScope{}, errors.New("authorization scope allows nothing: name its cidrs, hostnames or url_globs")
	}
	if err := ValidateTenants(t.Tenants); err != nil {
		return TargetScope{}, fmt.Errorf("authorization scope: %w", err)
	}
	if err := ValidateScopeEntries(t.Hostnames, t.URLGlobs); err != nil {
		return TargetScope{}, fmt.Errorf("authorization scope: %w", err)
	}
	if t.Deny != nil {
		if err := ValidateScopeEntries(t.Deny.Hostnames, t.Deny.URLGlobs); err != nil {
			return TargetScope{}, fmt.Errorf("authorization scope deny: %w", err)
		}
	}
	for _, list := range [][]string{t.CIDRs, denyCIDRs(t.Deny)} {
		if _, bad := parseCIDRs(list); bad != "" {
			return TargetScope{}, fmt.Errorf("authorization scope: invalid CIDR %q", bad)
		}
	}
	return t, nil
}

// Scope returns the target scope as a Scope that refuses everything outside
// its allow-list.
func (t TargetScope) Scope() Scope {
	return Scope{CIDRs: t.CIDRs, Hostnames: t.Hostnames, URLGlobs: t.URLGlobs, Tenants: t.Tenants, Deny: t.Deny, failClosed: true}
}

func denyCIDRs(d *Targets) []string {
	if d == nil {
		return nil
	}
	return d.CIDRs
}

// Within reports whether every target s allows is also allowed by outer,
// checked syntactically: no DNS, deterministic. Each of s's allow entries
// (its bounded hops among them) must be covered by an outer allow entry, and
// every outer carve-out that touches them must be carried in s's own deny
// list. Anything that cannot be proven inside is not inside; the error names
// the entry.
func (s Scope) Within(outer TargetScope) error {
	if s.IsEmpty() {
		return errors.New("the scope names no targets, which allows every target; list the targets inside the authorization")
	}
	if err := outer.Scope().ValidateBoundaries(); err != nil {
		return fmt.Errorf("authorization scope: %w", err)
	}
	if err := s.ValidateDNSPins(); err != nil {
		return err
	}
	if err := ValidateTenants(s.Tenants); err != nil {
		return err
	}
	if err := ValidateTenants(outer.Tenants); err != nil {
		return fmt.Errorf("authorization scope: %w", err)
	}
	if len(outer.Tenants) > 0 {
		if len(s.Tenants) == 0 {
			return fmt.Errorf("the scope names no tenants, so it is not limited to the authorization's tenants %v", outer.Tenants)
		}
		for _, t := range s.Tenants {
			if !slices.Contains(outer.Tenants, t) {
				return fmt.Errorf("tenant %q is outside the authorization's tenants", t)
			}
		}
	}
	o, err := compileTargets(outer.CIDRs, outer.Hostnames, outer.URLGlobs)
	if err != nil {
		return fmt.Errorf("authorization scope: %w", err)
	}
	allow := s.withBoundedHop()
	in, err := compileTargets(allow.CIDRs, allow.Hostnames, allow.URLGlobs)
	if err != nil {
		return err
	}
	for _, e := range in.entries {
		if !o.covers(e) {
			return fmt.Errorf("%s is outside the authorization's scope", e.raw)
		}
	}
	if outer.Deny != nil {
		od, err := compileTargets(outer.Deny.CIDRs, outer.Deny.Hostnames, outer.Deny.URLGlobs)
		if err != nil {
			return fmt.Errorf("authorization deny: %w", err)
		}
		var sd compiled
		if s.Deny != nil {
			if sd, err = compileTargets(s.Deny.CIDRs, s.Deny.Hostnames, s.Deny.URLGlobs); err != nil {
				return fmt.Errorf("deny: %w", err)
			}
		}
		for _, d := range od.entries {
			for _, e := range in.entries {
				if overlaps(d, e) && !sd.covers(d) {
					return fmt.Errorf("%s includes the authorization's carve-out %s; add it to the scope's deny list", e.raw, d.raw)
				}
			}
		}
	}
	outerScope := outer.Scope()
	for i, pin := range s.DNSPins {
		if !scopeAllowsHost(outerScope, pin.Hostname) {
			return fmt.Errorf("dns_pins[%d].hostname %q is outside the authorization's scope or is denied", i, pin.Hostname)
		}
		for j, ip := range pin.IPs {
			if scopeDeniesIP(outerScope, ip) {
				return fmt.Errorf("dns_pins[%d].ips[%d] %q is explicitly denied by the authorization", i, j, ip)
			}
		}
	}
	return nil
}

// entryKind is the shape of one scope entry.
type entryKind int

const (
	kindNet    entryKind = iota // a CIDR or a bare IP
	kindHost                    // an exact hostname
	kindSuffix                  // a leading-dot suffix (.example.com)
	kindGlob                    // a URL glob
)

type entry struct {
	raw  string
	kind entryKind
	net  *net.IPNet // kindNet
	host string     // kindHost, kindSuffix (with its dot); kindGlob: the pinned host, "" if not pinned
	lit  string     // kindGlob: the literal prefix before any wildcard
	open bool       // kindGlob: literal followed by a single trailing "*" and nothing else
}

type compiled struct{ entries []entry }

func compileTargets(cidrs, hosts, globs []string) (compiled, error) {
	var c compiled
	nets, bad := parseCIDRs(cidrs)
	if bad != "" {
		return c, fmt.Errorf("invalid CIDR %q", bad)
	}
	for i, n := range nets {
		c.entries = append(c.entries, entry{raw: strings.TrimSpace(cidrs[i]), kind: kindNet, net: n})
	}
	for _, h := range hosts {
		if strings.TrimSpace(h) == "" {
			continue
		}
		host := scopeHost(h)
		switch {
		case net.ParseIP(host) != nil:
			ip := net.ParseIP(host)
			bits := 32
			if ip.To4() == nil {
				bits = 128
			}
			c.entries = append(c.entries, entry{raw: h, kind: kindNet, net: &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}})
		case strings.HasPrefix(host, "."):
			c.entries = append(c.entries, entry{raw: h, kind: kindSuffix, host: strings.ToLower(host)})
		default:
			c.entries = append(c.entries, entry{raw: h, kind: kindHost, host: strings.ToLower(host)})
		}
	}
	for _, g := range globs {
		if g = strings.TrimSpace(g); g == "" {
			continue
		}
		lit := g
		if i := strings.IndexAny(g, `*?[\`); i >= 0 {
			lit = g[:i]
		}
		c.entries = append(c.entries, entry{raw: g, kind: kindGlob, lit: lit, host: globHost(lit),
			open: strings.HasSuffix(g, "*") && len(lit) == len(g)-1})
	}
	return c, nil
}

// globHost is the host a URL glob's literal prefix pins: the literal must run
// past "scheme://host/", or a URL with another host could still match.
func globHost(lit string) string {
	i := strings.Index(lit, "://")
	if i < 0 {
		return ""
	}
	slash := strings.Index(lit[i+3:], "/")
	if slash < 0 {
		return ""
	}
	u, err := url.Parse(lit[:i+3+slash+1])
	if err != nil || u.Hostname() == "" {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// hostEntry turns a pinned glob host into the entry a host check uses.
func hostEntry(host string) entry {
	if ip := net.ParseIP(host); ip != nil {
		bits := 32
		if ip.To4() == nil {
			bits = 128
		}
		return entry{raw: host, kind: kindNet, net: &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}}
	}
	return entry{raw: host, kind: kindHost, host: host}
}

// covers reports whether c's entries allow every target e allows.
func (c compiled) covers(e entry) bool {
	for _, o := range c.entries {
		if coversEntry(o, e) {
			return true
		}
	}
	if e.kind == kindGlob && e.host != "" {
		return c.covers(hostEntry(e.host))
	}
	return false
}

func coversEntry(o, e entry) bool {
	switch e.kind {
	case kindNet:
		if o.kind != kindNet {
			return false
		}
		eOnes, eBits := e.net.Mask.Size()
		oOnes, oBits := o.net.Mask.Size()
		return oBits == eBits && oOnes <= eOnes && o.net.Contains(e.net.IP)
	case kindHost:
		return (o.kind == kindHost && o.host == e.host) || (o.kind == kindSuffix && strings.HasSuffix(e.host, o.host))
	case kindSuffix:
		return o.kind == kindSuffix && strings.HasSuffix(e.host, o.host)
	case kindGlob:
		return o.kind == kindGlob && (o.raw == e.raw || (o.open && strings.HasPrefix(e.lit, o.lit)))
	}
	return false
}

// overlaps reports whether some target could match both d and e. When it
// cannot be ruled out, it overlaps.
func overlaps(d, e entry) bool {
	if d.kind == kindGlob && e.kind == kindGlob {
		return strings.HasPrefix(d.lit, e.lit) || strings.HasPrefix(e.lit, d.lit)
	}
	if d.kind == kindGlob {
		if d.host == "" {
			return true
		}
		d = hostEntry(d.host)
	}
	if e.kind == kindGlob {
		if e.host == "" {
			return true
		}
		e = hostEntry(e.host)
	}
	switch {
	case d.kind == kindNet && e.kind == kindNet:
		return d.net.Contains(e.net.IP) || e.net.Contains(d.net.IP)
	case d.kind == kindNet || e.kind == kindNet:
		return false
	case d.kind == kindHost && e.kind == kindHost:
		return d.host == e.host
	case d.kind == kindHost:
		return strings.HasSuffix(d.host, e.host)
	case e.kind == kindHost:
		return strings.HasSuffix(e.host, d.host)
	}
	return strings.HasSuffix(d.host, e.host) || strings.HasSuffix(e.host, d.host)
}
