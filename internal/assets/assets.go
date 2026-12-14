// Package assets says what an asset is worth to its owner: how critical it
// is and what data it holds. The operator declares it as rules matched
// against an address, the way scope is, because findings name their asset
// by address and hosts are rediscovered on every sweep.
package assets

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"tester-harness/internal/sandbox"
)

// Criticality is how much an asset matters to its owner.
type Criticality string

// Criticalities, most critical first.
const (
	CrownJewel Criticality = "crown_jewel"
	High       Criticality = "high"
	Normal     Criticality = "normal"
	Low        Criticality = "low"
)

// Rank orders criticalities: crown_jewel 4 down to low 1, unknown 0.
func (c Criticality) Rank() int {
	switch c {
	case CrownJewel:
		return 4
	case High:
		return 3
	case Normal:
		return 2
	case Low:
		return 1
	}
	return 0
}

// DataClasses are the kinds of data a class may say an asset holds.
var DataClasses = []string{"regulated", "pii", "phi", "pci", "credentials", "internal", "public"}

// Class is one operator-declared rule: the assets it matches, how critical
// they are and what they hold.
type Class struct {
	Match                 sandbox.Targets `json:"match"`
	Criticality           Criticality     `json:"criticality"`
	DataClasses           []string        `json:"data_classes,omitempty"`
	AvailabilitySensitive bool            `json:"availability_sensitive,omitempty"`
	Note                  string          `json:"note,omitempty"`
}

// Validate reports why c cannot be declared.
func (c Class) Validate() error {
	if c.Criticality.Rank() == 0 {
		return fmt.Errorf("criticality %q is not one of crown_jewel, high, normal, low", c.Criticality)
	}
	for _, d := range c.DataClasses {
		if !slices.Contains(DataClasses, d) {
			return fmt.Errorf("data class %q is not one of %s", d, strings.Join(DataClasses, ", "))
		}
	}
	if c.Match.IsEmpty() {
		return errors.New("match names no cidrs, hostnames or url_globs")
	}
	if bad := sandbox.InvalidCIDR(c.Match.CIDRs); bad != "" {
		return fmt.Errorf("match: invalid CIDR %q", bad)
	}
	return nil
}
