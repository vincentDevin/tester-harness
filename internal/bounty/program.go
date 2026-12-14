// Package bounty reads a bug-bounty program's published scope and maps it to
// the scope the harness enforces. A program's scope is the client's
// authorization: what it lists in scope is allowed, what it lists out of
// scope is denied, and what the gate cannot enforce (an app, a repository)
// is reported, never dropped.
package bounty

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

// Asset types a program lists.
const (
	AssetDomain   = "domain"
	AssetWildcard = "wildcard"
	AssetURL      = "url"
	AssetCIDR     = "cidr"
	AssetIP       = "ip"
	AssetOther    = "other"
)

var assetTypes = []string{AssetDomain, AssetWildcard, AssetURL, AssetCIDR, AssetIP, AssetOther}

// Program is a bug-bounty program's scope and terms, whatever platform it
// came from.
type Program struct {
	Name     string  `json:"name"`
	Platform string  `json:"platform,omitempty"`
	URL      string  `json:"url,omitempty"`
	InScope  []Asset `json:"in_scope"`
	// OutOfScope assets are denied even inside an in-scope wildcard.
	OutOfScope []Asset `json:"out_of_scope,omitempty"`
	// ExcludedVulnTypes are the classes the program does not reward, as it
	// names them ("self-xss", "missing security headers").
	ExcludedVulnTypes []string `json:"excluded_vulnerability_types,omitempty"`
	// Prohibited are the testing activities the program forbids, from a
	// fixed list; they suggest the draft RoE's tool rules.
	Prohibited []string `json:"prohibited,omitempty"`
	// Rules are the program's conduct rules, kept as written.
	Rules []string `json:"rules,omitempty"`
	// Rubric is the program's severity labels and what each means.
	Rubric map[string]string `json:"rubric,omitempty"`
}

// Asset is one entry of a program's scope.
type Asset struct {
	Type  string `json:"type"`
	Value string `json:"value"`
	// AndBelow says a url covers every path under it.
	AndBelow    bool   `json:"and_below,omitempty"`
	Eligible    *bool  `json:"eligible_for_bounty,omitempty"`
	MaxSeverity string `json:"max_severity,omitempty"`
	Note        string `json:"note,omitempty"`
}

// Prohibited activities a program can list, each mapped to the draft RoE's
// tool rules by a fixed table.
const (
	ProhibitDoS        = "dos"
	ProhibitBruteForce = "brute_force"
	ProhibitAutomated  = "automated_scanning"
	ProhibitSocialEng  = "social_engineering"
	ProhibitPhysical   = "physical"
	ProhibitDataExfil  = "data_exfiltration"
)

var prohibitions = []string{ProhibitDoS, ProhibitBruteForce, ProhibitAutomated, ProhibitSocialEng, ProhibitPhysical, ProhibitDataExfil}

// The neutral format: a documented JSON form any platform's export can be
// converted to.
const (
	NeutralFormat  = "tester-harness-program"
	NeutralVersion = 1
)

// ErrFormat is a file that is not a program in the format given.
var ErrFormat = errors.New("bounty: not a program in that format")

// ParseNeutral reads the neutral format strictly: {"format":
// "tester-harness-program", "version": 1, "program": {...}}. An unknown
// field, asset type or prohibition is refused rather than skipped.
func ParseNeutral(r io.Reader) (Program, error) {
	var doc struct {
		Format  string  `json:"format"`
		Version int     `json:"version"`
		Program Program `json:"program"`
	}
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return Program{}, fmt.Errorf("%w: %w", ErrFormat, err)
	}
	if dec.More() {
		return Program{}, fmt.Errorf("%w: trailing data", ErrFormat)
	}
	if doc.Format != NeutralFormat || doc.Version != NeutralVersion {
		return Program{}, fmt.Errorf("%w: want format %q version %d, not %q version %d", ErrFormat, NeutralFormat, NeutralVersion, doc.Format, doc.Version)
	}
	p := doc.Program
	if strings.TrimSpace(p.Name) == "" {
		return Program{}, fmt.Errorf("%w: the program has no name", ErrFormat)
	}
	if err := p.validate(); err != nil {
		return Program{}, err
	}
	return p, nil
}

func (p Program) validate() error {
	if len(p.InScope) == 0 {
		return fmt.Errorf("%w: the program lists nothing in scope", ErrFormat)
	}
	for _, list := range [][]Asset{p.InScope, p.OutOfScope} {
		for _, a := range list {
			if !slices.Contains(assetTypes, a.Type) {
				return fmt.Errorf("%w: asset type %q is not one of %s", ErrFormat, a.Type, strings.Join(assetTypes, ", "))
			}
			if strings.TrimSpace(a.Value) == "" {
				return fmt.Errorf("%w: a %s asset has no value", ErrFormat, a.Type)
			}
		}
	}
	for _, x := range p.Prohibited {
		if !slices.Contains(prohibitions, x) {
			return fmt.Errorf("%w: prohibition %q is not one of %s", ErrFormat, x, strings.Join(prohibitions, ", "))
		}
	}
	return nil
}
