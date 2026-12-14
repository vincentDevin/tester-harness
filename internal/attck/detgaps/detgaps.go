// Package detgaps embeds a compact summary of the ATT&CK coverage provided
// by the ThreatDefence/agentic-attack-detections pack (which detection formats
// exist per technique, and how strong) and computes purple-team gap reports:
// for the ATT&CK techniques the harness's offensive tools exercise, which have
// a detection available and which are blind spots.
//
// Only the derived summary is embedded — the full multi-thousand-file rule pack
// stays an external reference the operator can point their SIEM at. The summary
// is pinned to the same ATT&CK Enterprise release as the attck catalogue
// (attck.DatasetVersion); a test enforces that they never diverge, so gap
// reports always resolve technique names against the release their IDs name.
package detgaps

import (
	_ "embed"
	"encoding/json"
	"sort"

	"tester-harness/internal/attck"
)

//go:embed agentic_coverage.json
var coverageJSON []byte

// Coverage is the pack's detection coverage for one ATT&CK technique.
type Coverage struct {
	Score     int      `json:"score"`
	RuleTypes []string `json:"rule_types"`
}

type dataset struct {
	DatasetVersion string              `json:"dataset_version"`
	Source         string              `json:"source"`
	Note           string              `json:"note"`
	TechniqueCount int                 `json:"technique_count"`
	Techniques     map[string]Coverage `json:"techniques"`
}

var data dataset

func init() {
	if err := json.Unmarshal(coverageJSON, &data); err != nil {
		panic("detgaps: invalid embedded dataset: " + err.Error())
	}
}

// Lookup returns the pack's coverage for a technique (normalized), if any.
func Lookup(technique string) (Coverage, bool) {
	c, ok := data.Techniques[attck.Normalize(technique)]
	return c, ok
}

// TechniqueGap is one row of a gap report: a technique the offensive toolset
// exercises, the tools that exercise it, and whether the detection pack covers it.
type TechniqueGap struct {
	Technique          string   `json:"technique"`
	Name               string   `json:"name,omitempty"`
	Tools              []string `json:"tools,omitempty"`
	DetectionAvailable bool     `json:"detection_available"`
	DetectionScore     int      `json:"detection_score,omitempty"`
	RuleTypes          []string `json:"rule_types,omitempty"`
}

// GapReport is the purple-team view: offensive techniques vs. available detections.
type GapReport struct {
	OffensiveATTCKVersion string         `json:"offensive_attack_version"`
	DetectionATTCKVersion string         `json:"detection_attack_version"`
	DetectionSource       string         `json:"detection_source"`
	TechniquesExercised   int            `json:"techniques_exercised"`
	WithDetection         int            `json:"techniques_with_detection"`
	BlindSpots            int            `json:"techniques_without_detection"`
	Techniques            []TechniqueGap `json:"techniques"`
}

// BuildGapReport inverts a tool→techniques map into a technique-centric gap
// report. offensiveVersion is the ATT&CK version of the offensive mapping (the
// attck dataset) so the report states both sides. Blind spots are listed first,
// then by descending detection strength, then by technique ID.
func BuildGapReport(toolTechniques map[string][]string, offensiveVersion string) GapReport {
	byTech := map[string][]string{} // technique -> tools
	for tool, ids := range toolTechniques {
		for _, id := range ids {
			n := attck.Normalize(id)
			byTech[n] = append(byTech[n], tool)
		}
	}

	rep := GapReport{
		OffensiveATTCKVersion: offensiveVersion,
		DetectionATTCKVersion: data.DatasetVersion,
		DetectionSource:       data.Source,
	}
	for tech, tools := range byTech {
		sort.Strings(tools)
		name, _ := attck.Name(tech)
		row := TechniqueGap{Technique: tech, Name: name, Tools: tools}
		if cov, ok := Lookup(tech); ok {
			row.DetectionAvailable = true
			row.DetectionScore = cov.Score
			row.RuleTypes = cov.RuleTypes
			rep.WithDetection++
		} else {
			rep.BlindSpots++
		}
		rep.Techniques = append(rep.Techniques, row)
	}
	rep.TechniquesExercised = len(rep.Techniques)

	sort.Slice(rep.Techniques, func(i, j int) bool {
		a, b := rep.Techniques[i], rep.Techniques[j]
		if a.DetectionAvailable != b.DetectionAvailable {
			return !a.DetectionAvailable // blind spots first
		}
		if a.DetectionScore != b.DetectionScore {
			return a.DetectionScore > b.DetectionScore
		}
		return a.Technique < b.Technique
	})
	return rep
}
