package bounty

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
)

// FormatBurpSuite is a Burp Suite target scope saved as JSON, with advanced
// scope control.
const FormatBurpSuite = "burp-suite"

// burpRule is one include or exclude rule of a Burp scope. Host, port and
// file are regular expressions.
type burpRule struct {
	Enabled  bool   `json:"enabled"`
	Protocol string `json:"protocol"`
	Host     string `json:"host"`
	Port     string `json:"port"`
	File     string `json:"file"`
}

// Rules that restrict nothing the gate scopes: any web protocol, a web
// host's ports as a platform's Burp export writes them, and every path.
var (
	burpProtocols = []string{"", "any", "http", "https"}
	burpPorts     = []string{"", "^80$", "^443$", "^(80|443)$", "^(443|80)$"}
	burpFiles     = []string{"", ".*", "^.*$", "^/.*", "^/.*$"}
)

// burpHostForms are the prefixes of a host regex the gate can enforce
// exactly, and whether each also admits the bare host.
var burpHostForms = []struct {
	prefix string
	bare   bool
}{{`.*\.`, false}, {`.+\.`, false}, {`(.*\.)?`, true}, {`(.+\.)?`, true}}

// ParseBurpSuite reads a Burp Suite scope: target.scope's include and
// exclude rules, from a scope or project options file whose other settings
// are not read. An included rule is in scope and an excluded one out of it;
// a disabled rule is skipped, as Burp skips it. A rule the gate can enforce
// becomes a domain, wildcard or IP asset, and any other an other asset
// saying why, so it is reported, not dropped or widened. The file names no
// program: the authorization's client does.
func ParseBurpSuite(r io.Reader) (Program, error) {
	var doc struct {
		Target struct {
			Scope json.RawMessage `json:"scope"`
		} `json:"target"`
	}
	dec := json.NewDecoder(r)
	if err := dec.Decode(&doc); err != nil {
		return Program{}, fmt.Errorf("%w: not a Burp Suite scope: %w", ErrFormat, err)
	}
	if dec.More() {
		return Program{}, fmt.Errorf("%w: trailing data", ErrFormat)
	}
	if len(doc.Target.Scope) == 0 {
		return Program{}, fmt.Errorf("%w: not a Burp Suite scope: it has no target.scope", ErrFormat)
	}
	// A scope that is not an object fails the strict read below.
	var mode struct {
		Advanced *bool `json:"advanced_mode"`
	}
	_ = json.Unmarshal(doc.Target.Scope, &mode)
	if mode.Advanced != nil && !*mode.Advanced {
		return Program{}, fmt.Errorf("%w: Burp's simple scope mode is not read: turn on advanced scope control and save the scope again", ErrFormat)
	}
	var scope struct {
		Advanced *bool      `json:"advanced_mode"`
		Include  []burpRule `json:"include"`
		Exclude  []burpRule `json:"exclude"`
	}
	sdec := json.NewDecoder(bytes.NewReader(doc.Target.Scope))
	sdec.DisallowUnknownFields()
	if err := sdec.Decode(&scope); err != nil {
		return Program{}, fmt.Errorf("%w: target.scope: %w", ErrFormat, err)
	}
	p := Program{InScope: burpAssets(scope.Include), OutOfScope: burpAssets(scope.Exclude)}
	if err := p.validate(); err != nil {
		return Program{}, err
	}
	return p, nil
}

// burpAssets maps a list's enabled rules to assets, each listed once.
func burpAssets(rules []burpRule) []Asset {
	var out []Asset
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		for _, a := range burpRuleAssets(r) {
			if !slices.Contains(out, a) {
				out = append(out, a)
			}
		}
	}
	return out
}

// burpRuleAssets maps a rule to the assets the gate enforces for it, or to
// an other asset saying why it cannot.
func burpRuleAssets(r burpRule) []Asset {
	var why string
	switch {
	case !slices.Contains(burpProtocols, strings.ToLower(r.Protocol)):
		why = fmt.Sprintf("protocol %q is not any, http or https", r.Protocol)
	case !slices.Contains(burpPorts, r.Port):
		why = "a port rule other than 80 or 443: the gate scopes hosts, not ports"
	case !slices.Contains(burpFiles, r.File):
		why = "a path rule: only every path (^/.*) is read"
	default:
		if as := burpHost(r.Host, "Burp host "+r.Host); as != nil {
			return as
		}
		why = `the host regex is not a literal host, its "^.*\." wildcard, or "^(.*\.)?" for both`
	}
	return []Asset{{Type: AssetOther, Value: describeBurp(r), Note: why}}
}

// burpHost maps a host regex the gate can enforce exactly: ^h$ is the host
// h, ^.*\.h$ or ^.+\.h$ its subdomains (the wildcard *.h), and ^(.*\.)?h$ or
// ^(.+\.)?h$ both. h is letters, digits and hyphens in labels joined by \.,
// or an IPv4 address, which takes no wildcard. Any other regex is nil.
func burpHost(re, note string) []Asset {
	s := strings.TrimSpace(re)
	if len(s) < 2 || s[0] != '^' || s[len(s)-1] != '$' {
		return nil
	}
	body, bare, sub := s[1:len(s)-1], true, false
	for _, f := range burpHostForms {
		if rest, ok := strings.CutPrefix(body, f.prefix); ok {
			body, bare, sub = rest, f.bare, true
			break
		}
	}
	labels := strings.Split(strings.ToLower(body), `\.`)
	for _, l := range labels {
		if l == "" || strings.Trim(l, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
			return nil
		}
	}
	host := strings.Join(labels, ".")
	if net.ParseIP(host) != nil {
		if sub {
			return nil
		}
		return []Asset{{Type: AssetIP, Value: host, Note: note}}
	}
	if len(labels) < 2 || strings.Trim(labels[len(labels)-1], "0123456789") == "" {
		return nil
	}
	var out []Asset
	if bare {
		out = append(out, Asset{Type: AssetDomain, Value: host, Note: note})
	}
	if sub {
		out = append(out, Asset{Type: AssetWildcard, Value: "*." + host, Note: note})
	}
	return out
}

// describeBurp writes a rule as its host and its other non-empty fields.
func describeBurp(r burpRule) string {
	parts := []string{"host=" + r.Host}
	for _, f := range [][2]string{{"protocol", r.Protocol}, {"port", r.Port}, {"file", r.File}} {
		if f[1] != "" {
			parts = append(parts, f[0]+"="+f[1])
		}
	}
	return strings.Join(parts, " ")
}
