package builtin

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"
)

// cveDeps are what the CVE tools read and write.
type cveDeps struct {
	server *mcp.Server
	cves   interface {
		Get(ctx context.Context, id string, engagementID int64) (pgdb.CVEDetail, error)
	}
	matches interface {
		List(ctx context.Context, engagementID int64, in pgdb.ListCVEMatches) ([]pgdb.CVEMatch, error)
		Assert(ctx context.Context, a pgdb.CVEAssertion) error
		Correlate(ctx context.Context, engagementID int64) (int, error)
	}
	bus    events.Bus
	logger *zap.Logger
}

// cveLimit is what every CVE surface says about what is matched.
const cveLimit = "Only services a discovery sweep recorded are matched: a scan you run yourself does not record services."

func registerCVETools(d cveDeps) {
	d.server.RegisterTool(toolapi.Tool{
		Name: mcp.ToolCVEMatches,
		Description: "List the CVEs that may touch this engagement's discovered services, strongest first, each with how far the match " +
			"goes: version_in_range (the service's version is inside an affected range), product_only (the product matches but its " +
			"version is unknown or is a distribution's build, whose fixes may be backported), and, when asked, version_out_of_range. " +
			"A match is information: anything active it leads to goes through the scope gate like any call. " + cveLimit,
		ShortDescription: "List CVEs that may touch the engagement's services",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"cve_id":         map[string]interface{}{"type": "string", "description": "Only this CVE"},
				"min_confidence": map[string]interface{}{"type": "string", "enum": []string{"version_in_range", "product_only", "version_out_of_range"}, "description": "Default product_only"},
				"limit":          map[string]interface{}{"type": "integer", "description": "At most this many (default and most 500)"},
			},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		return d.listMatches(ctx, args), nil
	})

	d.server.RegisterTool(toolapi.Tool{
		Name: mcp.ToolCVELookup,
		Description: "Show what is held about a CVE: its summary, each source that described it (with the digest of the import), " +
			"what each says is affected, the severities each gives, and this engagement's assertions about it.",
		ShortDescription: "Show what is held about a CVE",
		InputSchema: map[string]interface{}{
			"type":       "object",
			"properties": map[string]interface{}{"cve_id": map[string]interface{}{"type": "string", "description": "The CVE, such as CVE-2024-1234"}},
			"required":   []string{"cve_id"},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		return d.lookup(ctx, args), nil
	})

	d.server.RegisterTool(toolapi.Tool{
		Name: mcp.ToolAssertCVE,
		Description: "Put on record, for this engagement only, what a CVE affects, from an advisory you have read: the product " +
			"and the affected versions as comparators (\"< 1.29.1\", \">= 1.27.0, < 1.27.5\", alternatives joined by \"||\"). " +
			"It is labelled as your assertion wherever it is shown, never replaces imported data, and the engagement's services " +
			"are matched against it at once. " + cveLimit,
		ShortDescription: "Assert a CVE's affected versions for this engagement",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"cve_id":         map[string]interface{}{"type": "string"},
				"product":        map[string]interface{}{"type": "string", "description": "As the advisory names it, such as nginx or OpenSSH"},
				"vendor":         map[string]interface{}{"type": "string"},
				"affected_range": map[string]interface{}{"type": "string", "description": "The affected versions, as comparators"},
				"reference":      map[string]interface{}{"type": "string", "description": "Where the advisory says so (a URL or an id)"},
			},
			"required": []string{"cve_id", "product", "affected_range"},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		return d.assert(ctx, args), nil
	})
}

func (d cveDeps) engagement(ctx context.Context) (int64, *toolapi.ToolResult) {
	engID, _, _ := sandbox.AttributionFromContext(ctx)
	if engID == 0 {
		return 0, errResult("No active engagement. Call start_engagement first: CVE matches belong to an engagement.")
	}
	return engID, nil
}

func (d cveDeps) listMatches(ctx context.Context, args map[string]interface{}) *toolapi.ToolResult {
	engID, refused := d.engagement(ctx)
	if refused != nil {
		return refused
	}
	limit, _ := toInt64(args["limit"])
	list, err := d.matches.List(ctx, engID, pgdb.ListCVEMatches{CVE: strings.ToUpper(stringArg(args["cve_id"])),
		MinConfidence: stringArg(args["min_confidence"]), Limit: int(limit)})
	switch {
	case errors.Is(err, pgdb.ErrConfidence):
		return errResult("min_confidence " + err.Error() + ".")
	case err != nil:
		d.logger.Warn("Could not list CVE matches", zap.Int64("engagement_id", engID), zap.Error(err))
		return errResult(fmt.Sprintf("Could not list CVE matches: %v", err))
	}
	if len(list) == 0 {
		return textResult("No CVE matches. " + cveLimit + " CVE data is imported by the operator, or asserted with assert_cve.")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d CVE match(es), strongest first:\n", len(list))
	for _, m := range list {
		fmt.Fprintf(&b, "%s [%s] %s:%d/%s %s %s (%s)", m.CVE, m.Confidence, m.Address, m.Port, m.Proto, m.Product, m.ProductVersion, m.Status)
		if m.Summary != "" {
			fmt.Fprintf(&b, ": %s", truncate(m.Summary, 160))
		}
		b.WriteByte('\n')
	}
	return textResult(b.String())
}

func (d cveDeps) lookup(ctx context.Context, args map[string]interface{}) *toolapi.ToolResult {
	engID, refused := d.engagement(ctx)
	if refused != nil {
		return refused
	}
	id := strings.ToUpper(strings.TrimSpace(stringArg(args["cve_id"])))
	detail, err := d.cves.Get(ctx, id, engID)
	switch {
	case errors.Is(err, pgdb.ErrNotFound):
		return errResult(id + " is not held: no imported data names it, and this engagement has not asserted it.")
	case err != nil:
		return errResult(fmt.Sprintf("Could not read %s: %v", id, err))
	}
	return jsonResult(detail)
}

func (d cveDeps) assert(ctx context.Context, args map[string]interface{}) *toolapi.ToolResult {
	engID, refused := d.engagement(ctx)
	if refused != nil {
		return refused
	}
	source, connID := sourceFromContext(ctx)
	by := "agent"
	if connID != "" {
		by += ":" + connID
	}
	a := pgdb.CVEAssertion{EngagementID: engID, CVE: strings.ToUpper(strings.TrimSpace(stringArg(args["cve_id"]))),
		Vendor: stringArg(args["vendor"]), Product: stringArg(args["product"]), Constraint: stringArg(args["affected_range"]),
		Reference: stringArg(args["reference"]), AssertedBy: by}
	if err := d.matches.Assert(ctx, a); err != nil {
		return errResult(fmt.Sprintf("The assertion was not kept: %v.", err))
	}
	n, err := d.matches.Correlate(ctx, engID)
	if err != nil {
		d.logger.Warn("An assertion was kept but not matched yet", zap.Int64("engagement_id", engID), zap.Error(err))
	}
	if d.bus != nil {
		d.bus.Publish(events.ActivityEvent{
			Type: events.TypeCVEAsserted, Source: source, ConnID: connID, Status: events.StatusCompleted, ToolName: mcp.ToolAssertCVE,
			EngagementID: engID, Title: fmt.Sprintf("%s asserted to affect %s %s", a.CVE, a.Product, a.Constraint),
			Payload: map[string]any{"cve_id": a.CVE, "product": a.Product, "vendor": a.Vendor, "constraint": a.Constraint, "reference": a.Reference, "by": by},
		})
	}
	return textResult(fmt.Sprintf("Kept as this engagement's assertion. The engagement holds %d CVE match(es) now; list them with cve_matches. %s", n, cveLimit))
}

func textResult(s string) *toolapi.ToolResult {
	return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: s}}}
}
