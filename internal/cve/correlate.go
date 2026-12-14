package cve

import (
	"strings"

	"tester-harness/internal/svcprint"
	"tester-harness/internal/vercmp"
)

// How far a match goes. Correlation reads stored data only: it sends nothing
// to any target.
const (
	// VersionInRange is a service of the product whose version is inside an
	// affected range.
	VersionInRange = "version_in_range"
	// ProductOnly is a service of the product whose version is not known,
	// cannot be ordered, or is a distribution's build.
	ProductOnly = "product_only"
	// VersionOutOfRange is a service of the product whose version is
	// outside every affected range: recorded so the check is visible, not
	// listed as a hit.
	VersionOutOfRange = "version_out_of_range"
)

var rank = map[string]int{VersionOutOfRange: 0, ProductOnly: 1, VersionInRange: 2}

// Service is a discovered service as correlation reads it.
type Service struct {
	ID    int64
	Print svcprint.Print
}

// Claim says a CVE affects some versions of a product: an imported source's
// record, or an agent's assertion for one engagement.
type Claim struct {
	CVE        string
	Source     string
	Product    string
	Ecosystem  string
	Constraint string
}

// Match is what the claims about a CVE say about one service.
type Match struct {
	CVE        string `json:"cve_id"`
	ServiceID  int64  `json:"service_id"`
	Confidence string `json:"confidence"`
	Basis      Basis  `json:"basis"`
}

// Basis is why a match has its confidence: the claim that decided it and
// what was read of the service.
type Basis struct {
	Source     string `json:"source"`
	Constraint string `json:"constraint"`
	Ecosystem  string `json:"ecosystem,omitempty"`
	Version    string `json:"service_version,omitempty"`
	Distro     string `json:"distro,omitempty"`
	Reason     string `json:"reason"`
}

// Correlate matches each service to the claims about its product. When
// several claims speak to one CVE and service, the strongest match stands:
// in range over product only over out of range.
func Correlate(services []Service, claims []Claim) []Match {
	type key struct {
		cve string
		svc int64
	}
	best := map[key]Match{}
	var order []key
	for _, s := range services {
		if s.Print.Product == "" {
			continue
		}
		for _, c := range claims {
			if c.Product != s.Print.Product {
				continue
			}
			m, ok := match(s, c)
			if !ok {
				continue
			}
			k := key{c.CVE, s.ID}
			prev, seen := best[k]
			if !seen {
				order = append(order, k)
			}
			if !seen || rank[m.Confidence] > rank[prev.Confidence] {
				best[k] = m
			}
		}
	}
	out := make([]Match, 0, len(order))
	for _, k := range order {
		out = append(out, best[k])
	}
	return out
}

// match is what one claim says about one service of its product.
func match(s Service, c Claim) (Match, bool) {
	r, err := vercmp.ParseConstraint(c.Constraint)
	if err != nil {
		return Match{}, false
	}
	m := Match{CVE: c.CVE, ServiceID: s.ID, Basis: Basis{Source: c.Source, Constraint: c.Constraint, Ecosystem: c.Ecosystem,
		Version: s.Print.Version, Distro: s.Print.Distro}}
	switch {
	case s.Print.Distro != "" && sameDistro(c.Ecosystem, s.Print.Distro):
		m.Confidence, m.Basis.Reason = ProductOnly, "a "+s.Print.Distro+" build: the banner shows the upstream version, not the package's"
	case s.Print.Distro != "":
		m.Confidence, m.Basis.Reason = ProductOnly, "a "+s.Print.Distro+" build: its fixes may be backported under the upstream version"
	case s.Print.Version == "":
		m.Confidence, m.Basis.Reason = ProductOnly, "the service's version is not known"
	default:
		in, certainty := r.Contains(s.Print.Version)
		switch {
		case certainty == vercmp.Unparsed:
			m.Confidence, m.Basis.Reason = ProductOnly, "the service's version cannot be ordered"
		case in:
			m.Confidence, m.Basis.Reason = VersionInRange, "the service's version is inside an affected range"
		default:
			m.Confidence, m.Basis.Reason = VersionOutOfRange, "the service's version is outside every affected range"
		}
	}
	return m, true
}

// sameDistro reports whether an OSV ecosystem ("Debian:12", "Ubuntu:22.04")
// is the distribution's own.
func sameDistro(ecosystem, distro string) bool {
	name, _, _ := strings.Cut(strings.ToLower(ecosystem), ":")
	return name == distro || (distro == "redhat" && (name == "red hat" || name == "rocky linux" || name == "almalinux"))
}
