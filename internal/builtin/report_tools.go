package builtin

import (
	"bytes"
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/evidence"
	"tester-harness/internal/mcp"
	"tester-harness/internal/report"
	"tester-harness/internal/toolapi"

	"go.uber.org/zap"
)

type reportDeps struct {
	server   *mcp.Server
	builder  *report.Builder
	evidence *evidence.Store
	index    *pgdb.EvidenceIndex
	logger   *zap.Logger
}

const renderReportTimeout = 60 * time.Second

func registerReportTools(d reportDeps) {
	if d.server == nil {
		return
	}
	if d.logger == nil {
		d.logger = zap.NewNop()
	}
	reporter := report.NewCoreReporter()

	tool := toolapi.Tool{
		Name:             mcp.ToolRenderReport,
		ShortDescription: "Render an engagement report (Markdown or JSON).",
		Description: "Render the report for an engagement, shaped for its reader by profile: technical (the default) " +
			"is everything, findings by priority with their evidence and an evidence appendix; exec is one to two " +
			"pages for decision makers, with what needs action and why, and no evidence or tool names; bounty is " +
			"one finding (finding_id) as a submission to the engagement's bug-bounty program, rated in its rubric " +
			"when program_severity names a rating there; disclosure is an advisory of every finding that is not a false " +
			"positive, with the timeline and credits given and the proof of concept withheld on request; ticket is one " +
			"finding as a remediation ticket, without proof or exploit detail. " +
			"Pass baseline_engagement_id to render a " +
			"retest report that classifies each finding as fixed, still open, regressed or new against " +
			"that earlier engagement. An optional narrative (executive summary, methodology, conclusion) " +
			"is included and its provenance is always disclosed. The rendered report is returned and " +
			"also stored as an evidence blob; the second content item gives its address.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"engagement_id":          map[string]interface{}{"type": "integer", "description": "Engagement to report on (required)."},
				"format":                 map[string]interface{}{"type": "string", "enum": reporter.Formats(), "description": "Output format (default markdown)."},
				"profile":                map[string]interface{}{"type": "string", "enum": reporter.Profiles(), "description": "Who the report is for (default technical)."},
				"baseline_engagement_id": map[string]interface{}{"type": "integer", "description": "Earlier engagement to compare against, for a retest report."},
				"finding_id":             map[string]interface{}{"type": "integer", "description": "The finding a one-finding profile (bounty) reports."},
				"program_severity":       map[string]interface{}{"type": "string", "description": "The finding's rating in the program's rubric, as the operator chose it."},
				"timeline": map[string]interface{}{
					"type":        "array",
					"description": "The disclosure's dated events.",
					"items": map[string]interface{}{"type": "object", "required": []string{"date", "event"}, "properties": map[string]interface{}{
						"date":  map[string]interface{}{"type": "string", "description": "YYYY-MM-DD"},
						"event": map[string]interface{}{"type": "string"},
					}},
				},
				"credits":      map[string]interface{}{"type": "string", "description": "Who the disclosure credits."},
				"withhold_poc": map[string]interface{}{"type": "boolean", "description": "Leave the proof of concept out of the disclosure."},
				"narrative": map[string]interface{}{
					"type":        "object",
					"description": "Optional prose sections. Set model to whoever wrote them; edited=true when a human revised them.",
					"properties": map[string]interface{}{
						"executive_summary": map[string]interface{}{"type": "string"},
						"methodology":       map[string]interface{}{"type": "string"},
						"conclusion":        map[string]interface{}{"type": "string"},
						"model":             map[string]interface{}{"type": "string"},
						"edited":            map[string]interface{}{"type": "boolean"},
					},
				},
			},
			"required": []string{"engagement_id"},
		},
	}

	d.server.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		if d.builder == nil {
			return errResult("Reports require Postgres."), nil
		}
		id, ok := toInt64(args["engagement_id"])
		if !ok || id <= 0 {
			return errResult("Missing or invalid `engagement_id`."), nil
		}
		format := strings.ToLower(strings.TrimSpace(stringArg(args["format"])))
		if format == "" {
			format = report.FormatMarkdown
		}
		opts := report.BuildOptions{Narrative: narrativeArg(args["narrative"]), ProgramSeverity: stringArg(args["program_severity"])}
		if fid, ok := toInt64(args["finding_id"]); ok {
			opts.FindingID = fid
		}
		if args["timeline"] != nil || args["credits"] != nil || args["withhold_poc"] != nil {
			adv, err := report.NewAdvisory(timelineArg(args["timeline"]), stringArg(args["credits"]), boolArg(args["withhold_poc"]))
			if err != nil {
				return errResult(err.Error()), nil
			}
			opts.Advisory = adv
		}

		ctx, cancel := context.WithTimeout(ctx, renderReportTimeout)
		defer cancel()
		var (
			rep report.Report
			err error
		)
		if baseline, ok := toInt64(args["baseline_engagement_id"]); ok && baseline > 0 {
			rep, err = d.builder.BuildRetest(ctx, baseline, id, opts)
		} else {
			rep, err = d.builder.Build(ctx, id, opts)
		}
		if err != nil {
			return errResult(err.Error()), nil
		}
		var buf bytes.Buffer
		profile := strings.ToLower(strings.TrimSpace(stringArg(args["profile"])))
		if profile == "" {
			profile = report.ProfileTechnical
		}
		if err := reporter.Render(ctx, &buf, rep, format, profile); err != nil {
			return errResult(err.Error()), nil
		}
		text := buf.String()

		meta := map[string]interface{}{"engagement_id": id, "format": format, "profile": profile, "bytes": len(text)}
		if ref, err := d.evidence.PutBlob([]byte(text), reportMediaType(format)); err != nil {
			d.logger.Warn("report: failed to store rendered report as evidence",
				zap.Int64("engagement_id", id), zap.Error(err))
		} else if addr := ref.Address(); addr != "" {
			meta["evidence_address"] = addr
			if ref.Truncated {
				meta["evidence_truncated"] = true
			}
			if err := d.index.Record(ctx, evidenceBlob(ref), pgdb.EvidenceRef{
				EngagementID: id, Kind: pgdb.EvidenceKindReport,
				RefTable: pgdb.EvidenceRefEngagements, RefID: strconv.FormatInt(id, 10),
			}); err != nil {
				d.logger.Warn("report: failed to index the rendered report",
					zap.Int64("engagement_id", id), zap.Error(err))
			}
		}
		metaJSON, err := json.Marshal(meta)
		if err != nil {
			return errResult("internal: marshal report metadata: " + err.Error()), nil
		}
		return &toolapi.ToolResult{Content: []toolapi.Content{
			{Type: "text", Text: text},
			{Type: "text", Text: string(metaJSON)},
		}}, nil
	})
}

func narrativeArg(raw any) report.Narrative {
	m, ok := raw.(map[string]interface{})
	if !ok {
		return report.Narrative{}
	}
	return report.Narrative{
		ExecutiveSummary: stringArg(m["executive_summary"]),
		Methodology:      stringArg(m["methodology"]),
		Conclusion:       stringArg(m["conclusion"]),
		Model:            stringArg(m["model"]),
		Edited:           boolArg(m["edited"]),
	}
}

// timelineArg reads the timeline's entries; one that is not an object reads
// as an entry with no date, which NewAdvisory refuses.
func timelineArg(raw any) []report.TimelineEntry {
	list, _ := raw.([]interface{})
	out := make([]report.TimelineEntry, len(list))
	for i, item := range list {
		m, _ := item.(map[string]interface{})
		out[i] = report.TimelineEntry{Date: stringArg(m["date"]), Event: stringArg(m["event"])}
	}
	return out
}

// reportMediaType is the media type a report renders as in a format.
func reportMediaType(format string) string {
	if strings.EqualFold(format, report.FormatJSON) {
		return "application/json"
	}
	return "text/markdown"
}
