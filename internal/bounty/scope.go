package bounty

import (
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"slices"
	"strings"

	"tester-harness/internal/sandbox"
)

// Mapped is a program's scope as the gate enforces it, and the assets it
// cannot enforce.
type Mapped struct {
	Scope       sandbox.TargetScope `json:"scope"`
	Unsupported []Unsupported       `json:"unsupported,omitempty"`
}

// Unsupported is an asset the gate cannot enforce, and why.
type Unsupported struct {
	Asset   Asset  `json:"asset"`
	InScope bool   `json:"in_scope"`
	Reason  string `json:"reason"`
}

// ErrAllowsNothing is a program none of whose in-scope assets the gate can
// enforce.
var ErrAllowsNothing = errors.New("bounty: none of the program's in-scope assets is one the gate can enforce")

// Map maps a program's scope to the enforced scope: each in-scope asset to
// what it allows, each out-of-scope asset to the same in deny, which the
// gate checks first. A wildcard "*.x" becomes ".x" (every subdomain, not x
// itself: the bare domain is allowed only if the program lists it). An asset
// the gate cannot enforce is listed as unsupported. The result parses as an
// authorization scope.
func Map(p Program) (Mapped, error) {
	var out Mapped
	var allow, deny sandbox.Targets
	for _, in := range []bool{true, false} {
		list, into := p.InScope, &allow
		if !in {
			list, into = p.OutOfScope, &deny
		}
		for _, a := range list {
			if why := add(into, a); why != "" {
				out.Unsupported = append(out.Unsupported, Unsupported{Asset: a, InScope: in, Reason: why})
			}
		}
	}
	for _, t := range []*sandbox.Targets{&allow, &deny} {
		t.CIDRs, t.Hostnames, t.URLGlobs = tidy(t.CIDRs), tidy(t.Hostnames), tidy(t.URLGlobs)
	}
	out.Scope = sandbox.TargetScope{CIDRs: allow.CIDRs, Hostnames: allow.Hostnames, URLGlobs: allow.URLGlobs}
	if !deny.IsEmpty() {
		out.Scope.Deny = &deny
	}
	raw, err := json.Marshal(out.Scope)
	if err != nil {
		return Mapped{}, err
	}
	if _, err := sandbox.ParseTargetScope(raw); err != nil {
		if allow.IsEmpty() {
			return out, ErrAllowsNothing
		}
		return Mapped{}, err
	}
	return out, nil
}

// add adds what an asset allows (or, in a deny list, denies) to t, or says
// why it cannot.
func add(t *sandbox.Targets, a Asset) string {
	v := strings.ToLower(strings.TrimSpace(a.Value))
	switch a.Type {
	case AssetDomain:
		if !validHost(v) {
			return "not a host name"
		}
		t.Hostnames = append(t.Hostnames, v)
	case AssetWildcard:
		rest, ok := strings.CutPrefix(v, "*.")
		if !ok || strings.Contains(rest, "*") || !validHost(rest) {
			return "only a leading \"*.\" wildcard can be enforced"
		}
		t.Hostnames = append(t.Hostnames, "."+rest)
	case AssetCIDR:
		if _, n, err := net.ParseCIDR(v); err == nil {
			t.CIDRs = append(t.CIDRs, n.String())
		} else {
			return "not a CIDR"
		}
	case AssetIP:
		ip := net.ParseIP(v)
		switch {
		case ip == nil:
			return "not an IP address"
		case ip.To4() != nil:
			t.CIDRs = append(t.CIDRs, ip.String()+"/32")
		default:
			t.CIDRs = append(t.CIDRs, ip.String()+"/128")
		}
	case AssetURL:
		return addURL(t, v, a.AndBelow)
	default:
		return "an asset the gate cannot check a call against: test it by hand, as the program allows"
	}
	return ""
}

// addURL adds a url: one without a scheme or path is its host; one with a
// path is a glob, covering the paths below it only when the program says so.
func addURL(t *sandbox.Targets, v string, andBelow bool) string {
	if !strings.Contains(v, "://") {
		host, path, _ := strings.Cut(v, "/")
		if path == "" && validHost(host) {
			t.Hostnames = append(t.Hostnames, host)
			return ""
		}
		v = "https://" + v
	}
	u, err := url.Parse(v)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "not an http(s) URL"
	}
	if u.Path == "" || u.Path == "/" {
		if !validHost(u.Hostname()) && net.ParseIP(u.Hostname()) == nil {
			return "not an http(s) URL"
		}
		t.Hostnames = append(t.Hostnames, u.Hostname())
		return ""
	}
	glob := u.Scheme + "://" + u.Host + u.EscapedPath()
	if andBelow {
		glob = strings.TrimSuffix(glob, "/") + "/*"
	}
	t.URLGlobs = append(t.URLGlobs, glob)
	return ""
}

// validHost reports whether s is a host name the gate matches: letters,
// digits, hyphens and dots, with at least one dot.
func validHost(s string) bool {
	if s == "" || !strings.Contains(s, ".") || strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") || strings.Contains(s, "..") {
		return false
	}
	for _, r := range s {
		if !(r == '-' || r == '.' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z') {
			return false
		}
	}
	return true
}

func tidy(list []string) []string {
	if len(list) == 0 {
		return nil
	}
	slices.Sort(list)
	return slices.Compact(list)
}

// Covering names the program's assets that target falls under, as the gate
// would read a call to it: in is the most specific in-scope asset admitting
// it, out an out-of-scope asset excluding it, which wins. Either is nil when
// none does, and both are when target names no host.
func (p Program) Covering(target string) (in, out *Asset) {
	if len(sandbox.Hosts([]string{target})) == 0 {
		return nil, nil
	}
	return covering(p.InScope, target), covering(p.OutOfScope, target)
}

func covering(assets []Asset, target string) *Asset {
	var best *Asset
	for i, a := range assets {
		var t sandbox.Targets
		if add(&t, a) != "" {
			continue
		}
		scope := sandbox.TargetScope{CIDRs: t.CIDRs, Hostnames: t.Hostnames, URLGlobs: t.URLGlobs}.Scope()
		if scope.Allow([]string{target}) == nil && (best == nil || specificity(a) > specificity(*best)) {
			best = &assets[i]
		}
	}
	return best
}

// specificity ranks assets that admit the same target: a named host or URL
// over a network or a wildcard, then the longer value.
func specificity(a Asset) int {
	n := len(a.Value)
	if a.Type != AssetWildcard && a.Type != AssetCIDR {
		n += 1 << 16
	}
	return n
}
