package builtin

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"tester-harness/internal/attck"
	"tester-harness/internal/attck/detgaps"
	"tester-harness/internal/attck/toolmap"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/mcp"
	"tester-harness/internal/toolapi"

	"go.uber.org/zap"
)

// registerCoverageGapsTool exposes a purple-team ATT&CK gap report: for the
// techniques the offensive toolset exercises, which have a detection available
// in the agentic-attack-detections pack and which are blind spots worth
// exercising to find holes in a defensive stack. It is a static catalogue
// comparison and needs no database or live SIEM.
func registerCoverageGapsTool(mcpServer *mcp.Server, packs *pgdb.DetectionPacks, logger *zap.Logger) {
	tool := toolapi.Tool{
		Name:             "coverage_gaps",
		ShortDescription: "Purple-team ATT&CK gap report: offensive techniques vs. available detections.",
		Description: "Report, for the ATT&CK techniques the harness's offensive tools exercise, which have a " +
			"detection available in the ThreatDefence/agentic-attack-detections pack and which are blind " +
			"spots. Blind spots are the techniques most worth exercising to find holes in a defensive stack. " +
			"By default it covers every tool with an ATT&CK mapping; pass `tools` to scope it to a specific " +
			"toolset (e.g. an engagement role's tools), or `techniques` to check specific ATT&CK IDs directly. " +
			"This is a static comparison of the tool→technique map against the pack's technique coverage; it " +
			"does not query a live SIEM. Both the offensive tool map and the detection pack are " +
			"pinned to ATT&CK Enterprise v" + attck.DatasetVersion + ".",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"tools": map[string]interface{}{
					"type":        "array",
					"items":       map[string]interface{}{"type": "string"},
					"description": "Optional: restrict to these tool names. Default: all tools with an ATT&CK mapping.",
				},
				"techniques": map[string]interface{}{
					"type":        "array",
					"items":       map[string]interface{}{"type": "string"},
					"description": "Optional: check these ATT&CK technique IDs directly instead of deriving from tools.",
				},
			},
		},
	}

	mcpServer.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		toolTechniques := gapInputs(args)
		rep := buildGapReport(ctx, packs, toolTechniques)
		jsonBytes, _ := json.MarshalIndent(rep, "", "  ")
		return &toolapi.ToolResult{
			Content: []toolapi.Content{
				{Type: "text", Text: renderGapReport(rep) + "\n\n```json\n" + string(jsonBytes) + "\n```"},
			},
		}, nil
	})

	logger.Info("Coverage gaps tool registered successfully")
}

// buildGapReport prefers imported detection packs when any have been imported,
// and falls back to the embedded coverage summary otherwise. The report's
// DetectionSource states which it used.
func buildGapReport(ctx context.Context, packs *pgdb.DetectionPacks, toolTechniques map[string][]string) detgaps.GapReport {
	if packs != nil {
		if cov, err := packs.TechniqueCoverage(ctx); err == nil && len(cov) > 0 {
			return gapReportFromPacks(toolTechniques, cov)
		}
	}
	return detgaps.BuildGapReport(toolTechniques, attck.DatasetVersion)
}

// gapReportFromPacks builds the same report shape as detgaps.BuildGapReport, but
// a technique's detection availability, score (rule count) and rule types come
// from the imported packs rather than the embedded summary.
func gapReportFromPacks(toolTechniques map[string][]string, cov map[string]pgdb.TechniqueCoverage) detgaps.GapReport {
	byTech := map[string][]string{}
	for tool, ids := range toolTechniques {
		for _, id := range ids {
			byTech[attck.Normalize(id)] = append(byTech[attck.Normalize(id)], tool)
		}
	}
	total := 0
	for _, c := range cov {
		total += c.RuleCount
	}
	rep := detgaps.GapReport{
		OffensiveATTCKVersion: attck.DatasetVersion,
		DetectionATTCKVersion: attck.DatasetVersion,
		DetectionSource:       fmt.Sprintf("imported detection packs (%d rules)", total),
	}
	for tech, tools := range byTech {
		sort.Strings(tools)
		name, _ := attck.Name(tech)
		row := detgaps.TechniqueGap{Technique: tech, Name: name, Tools: tools}
		if c, ok := cov[tech]; ok && c.RuleCount > 0 {
			row.DetectionAvailable = true
			row.DetectionScore = c.RuleCount
			row.RuleTypes = c.Formats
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

// gapInputs resolves the tool→techniques map a gap report is built from: an
// explicit technique list wins, else an explicit tool list, else every mapped tool.
func gapInputs(args map[string]interface{}) map[string][]string {
	if ids := coverageStrings(args["techniques"]); len(ids) > 0 {
		m := map[string][]string{}
		for _, id := range ids {
			m["(requested)"] = append(m["(requested)"], attck.Normalize(id))
		}
		return m
	}
	if names := coverageStrings(args["tools"]); len(names) > 0 {
		m := map[string][]string{}
		for _, name := range names {
			if techs := toolmap.Techniques(name); len(techs) > 0 {
				m[name] = techs
			}
		}
		return m
	}
	return toolmap.All()
}

func coverageStrings(v interface{}) []string {
	raw, ok := v.([]interface{})
	if !ok {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
			out = append(out, strings.TrimSpace(s))
		}
	}
	return out
}

func renderGapReport(rep detgaps.GapReport) string {
	var b strings.Builder
	b.WriteString("Purple-team ATT&CK coverage gap report\n")
	fmt.Fprintf(&b, "Offensive map: ATT&CK v%s (harness tool->technique)\n", rep.OffensiveATTCKVersion)
	fmt.Fprintf(&b, "Detections:    %s (%s)\n\n", rep.DetectionATTCKVersion, rep.DetectionSource)
	fmt.Fprintf(&b, "%d techniques exercised · %d with a detection available · %d blind spots\n",
		rep.TechniquesExercised, rep.WithDetection, rep.BlindSpots)

	var blind, covered []detgaps.TechniqueGap
	for _, row := range rep.Techniques {
		if row.DetectionAvailable {
			covered = append(covered, row)
		} else {
			blind = append(blind, row)
		}
	}

	if len(blind) > 0 {
		b.WriteString("\nBLIND SPOTS (exercised by your tools, no detection in the pack):\n")
		for _, r := range blind {
			fmt.Fprintf(&b, "  %-10s %-34s %s\n", r.Technique, truncate(r.Name, 34), strings.Join(r.Tools, ", "))
		}
	}
	if len(covered) > 0 {
		b.WriteString("\nCOVERED (detection available; score = pack signal strength):\n")
		for _, r := range covered {
			fmt.Fprintf(&b, "  %-10s %-34s score %-5d [%s] %s\n",
				r.Technique, truncate(r.Name, 34), r.DetectionScore,
				strings.Join(r.RuleTypes, " "), strings.Join(r.Tools, ", "))
		}
	}
	return b.String()
}
