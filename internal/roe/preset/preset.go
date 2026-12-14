// Package preset holds Rules of Engagement drafts an operator or agent can
// start from: a named roe.Document with everything but the scope filled in.
package preset

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"

	"tester-harness/internal/beacontest"
	"tester-harness/internal/intercept"
	"tester-harness/internal/roe"
	"tester-harness/internal/sandbox"
)

// DetectionValidation is the blue-team preset: beacon tests, no exploitation.
const DetectionValidation = "detection_validation"

// Preset is a named starting document. Its scope is left empty: the scope
// comes from the client's signed authorization.
type Preset struct {
	Name        string       `json:"name"`
	Title       string       `json:"title"`
	Description string       `json:"description"`
	Document    roe.Document `json:"document"`
}

const beaconDeploy = "beacon_test_deploy"

// postExploitation are tools that only make sense after a compromise; they
// are not all high risk, but a validation engagement has no use for them.
var postExploitation = []string{"mimikatz", "linpeas", "winpeas", "bloodhound"}

// All returns every preset.
func All() []Preset {
	return []Preset{detectionValidation()}
}

// Lookup returns the named preset.
func Lookup(name string) (Preset, bool) {
	for _, p := range All() {
		if p.Name == name {
			return p, true
		}
	}
	return Preset{}, false
}

// Seed returns the named preset's document with overlay's top-level clauses
// replacing the preset's. An empty or null overlay is the preset as it stands.
func Seed(name string, overlay []byte) ([]byte, error) {
	p, ok := Lookup(name)
	if !ok {
		return nil, fmt.Errorf("%w: unknown preset %q", roe.ErrInvalid, name)
	}
	if len(bytes.TrimSpace(overlay)) == 0 {
		overlay = nil
	}
	merged, err := clauses(p.Document)
	over, oerr := clauses(json.RawMessage(overlay))
	if err = errors.Join(err, oerr); err != nil {
		return nil, fmt.Errorf("%w: document must be an object: %w", roe.ErrInvalid, err)
	}
	maps.Copy(merged, over)
	return json.Marshal(merged)
}

// clauses splits a document into its top-level clauses.
func clauses(v any) (map[string]json.RawMessage, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var m map[string]json.RawMessage
	return m, json.Unmarshal(raw, &m)
}

func detectionValidation() Preset {
	var tools []roe.ToolRule
	tools = append(tools, roe.ToolRule{MatchType: intercept.MatchTool, Pattern: "beacon_test_*", Action: intercept.Allow,
		Reason: "benign, self-cleaning beacon tests on the boxes declared in config"})
	for _, name := range slices.Concat(sandbox.HighRiskTools(), postExploitation) {
		if name == beaconDeploy {
			continue
		}
		tools = append(tools, roe.ToolRule{MatchType: intercept.MatchTool, Pattern: name, Action: intercept.Deny,
			Reason: "detection validation exercises techniques through beacon tests, never by exploitation"})
	}

	var campaign []roe.CampaignEntry
	seen := map[string]bool{}
	for _, t := range beacontest.Catalog() {
		if seen[t.ATTCK] {
			continue
		}
		seen[t.ATTCK] = true
		campaign = append(campaign, roe.CampaignEntry{Technique: t.ATTCK, Rationale: "exercised by beacon test " + t.ID})
	}

	return Preset{
		Name:  DetectionValidation,
		Title: "Detection validation",
		Description: "Validate a defensive stack: beacon tests on the declared boxes are allowed, every exploitation " +
			"and post-exploitation tool is denied, off-plan exploits are refused, and the campaign is the beacon " +
			"catalogue's techniques. Add the scope from the signed authorization before signing.",
		Document: roe.Document{
			SchemaVersion: roe.SchemaVersion,
			Tools:         tools,
			Campaign:      campaign,
			Deviation:     &roe.DeviationPolicy{Tools: roe.DeviationAsk, Exploits: roe.DeviationDeny},
		},
	}
}
