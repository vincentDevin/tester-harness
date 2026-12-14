package assets

import (
	"net"
	"strings"

	"tester-harness/internal/sandbox"
)

// Resolution is the class an asset resolved to. Known is false when no
// class matched: the asset is unclassified, never silently normal.
type Resolution struct {
	Known     bool   `json:"known"`
	Class     Class  `json:"class"`
	MatchedBy string `json:"matched_by,omitempty"`
}

// Specificity tiers, most specific first.
const (
	tierCIDR = iota + 1
	tierSuffix
	tierGlob
	tierExact
)

type hit struct {
	tier, length int
	rule         string
}

func (h hit) beats(o hit) bool {
	if h.tier != o.tier {
		return h.tier > o.tier
	}
	return h.length > o.length
}

// Resolve picks the class for the asset a target names (a URL, host,
// host:port or IP). The most specific match wins: an exact host, then a URL
// glob (longest literal prefix), then a host suffix (longest), then a CIDR
// (longest prefix). Equally specific matches go to the more critical class,
// then the earlier one.
func Resolve(classes []Class, target string) Resolution {
	host, isURL := sandbox.TargetHost(target)
	if host == "" {
		return Resolution{}
	}
	raw := strings.TrimSpace(target)
	var (
		best  Resolution
		bestH hit
	)
	for _, c := range classes {
		h, ok := match(c.Match, host, isURL, raw)
		if !ok {
			continue
		}
		if !best.Known || h.beats(bestH) || (!bestH.beats(h) && c.Criticality.Rank() > best.Class.Criticality.Rank()) {
			best, bestH = Resolution{Known: true, Class: c, MatchedBy: h.rule}, h
		}
	}
	return best
}

// match is m's most specific rule that matches the asset.
func match(m sandbox.Targets, host string, isURL bool, raw string) (hit, bool) {
	var (
		best  hit
		found bool
	)
	take := func(h hit) {
		if !found || h.beats(best) {
			best, found = h, true
		}
	}
	ip := net.ParseIP(host)
	for _, e := range m.Hostnames {
		e = strings.ToLower(strings.TrimSpace(e))
		switch {
		case e == "":
		case strings.HasPrefix(e, "."):
			if ip == nil && strings.HasSuffix(host, e) {
				take(hit{tierSuffix, len(e), "hostname " + e})
			}
		case e == host || (ip != nil && ip.Equal(net.ParseIP(e))):
			take(hit{tierExact, len(e), "hostname " + e})
		}
	}
	if isURL {
		for _, g := range m.URLGlobs {
			if g = strings.TrimSpace(g); g != "" && sandbox.URLGlobMatches(g, raw) {
				lit := g
				if i := strings.IndexAny(g, `*?[\`); i >= 0 {
					lit = g[:i]
				}
				take(hit{tierGlob, len(lit), "url_glob " + g})
			}
		}
	}
	if ip != nil {
		for _, c := range m.CIDRs {
			c = strings.TrimSpace(c)
			n := cidrOf(c)
			if n != nil && n.Contains(ip) {
				ones, _ := n.Mask.Size()
				take(hit{tierCIDR, ones, "cidr " + c})
			}
		}
	}
	return best, found
}

func cidrOf(s string) *net.IPNet {
	if _, n, err := net.ParseCIDR(s); err == nil {
		return n
	}
	if ip := net.ParseIP(s); ip != nil {
		bits := 128
		if ip.To4() != nil {
			ip, bits = ip.To4(), 32
		}
		return &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}
	}
	return nil
}
