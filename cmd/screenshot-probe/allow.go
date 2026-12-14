package main

import (
	"net"
	"net/url"
	"slices"
	"strings"
)

// allowList is the hosts a capture may load from: the page's host and the
// engagement scope's hosts, as exact names, ".suffix" names, addresses or
// CIDRs. Ports do not matter.
type allowList struct {
	names    []string
	suffixes []string
	nets     []*net.IPNet
}

func newAllowList(entries []string) allowList {
	var a allowList
	for _, e := range entries {
		e = strings.ToLower(strings.TrimSpace(e))
		switch {
		case e == "":
		case strings.HasPrefix(e, "."):
			a.suffixes = append(a.suffixes, e)
		case strings.Contains(e, "/"):
			if _, n, err := net.ParseCIDR(e); err == nil {
				a.nets = append(a.nets, n)
			}
		default:
			a.names = append(a.names, strings.Trim(e, "[]"))
		}
	}
	return a
}

// allows reports whether a request to raw may go out. Requests that reach no
// network (data:, blob:, about:) may; any other scheme than http(s) and
// ws(s) may not.
func (a allowList) allows(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "data", "blob", "about":
		return true
	case "http", "https", "ws", "wss":
	default:
		return false
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return false
	}
	if slices.Contains(a.names, host) {
		return true
	}
	for _, s := range a.suffixes {
		if strings.HasSuffix(host, s) {
			return true
		}
	}
	if ip := net.ParseIP(host); ip != nil {
		for _, n := range a.nets {
			if n.Contains(ip) {
				return true
			}
		}
	}
	return false
}

// hostOf is the host a request was for, for the record of what was blocked.
func hostOf(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
		return strings.ToLower(u.Hostname())
	}
	return raw
}
