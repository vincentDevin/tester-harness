package builtin

import (
	"context"
	"fmt"
	"strings"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/mcp"
	"tester-harness/internal/osint"
	"tester-harness/internal/toolapi"

	"go.uber.org/zap"
)

const osintResearchAssetSample = 200

type osintSweepDeps struct {
	server      *mcp.Server
	sweeper     *osint.Sweeper
	assets      *pgdb.OSINTAssets
	notes       *pgdb.ResearchNotes
	engagements *pgdb.Engagements
	logger      *zap.Logger
}

// registerOSINTSweepTools registers the native OSINT capability: a scope-gated
// passive sweep plus the research-document read/append tools. These are
// recon-role-gated like every other built-in — a bound role ACL filters them.
func registerOSINTSweepTools(d osintSweepDeps) {
	if d.logger == nil {
		d.logger = zap.NewNop()
	}
	registerOSINTSweep(d)
	registerResearchAppend(d)
	registerResearchGet(d)

	d.logger.Info("OSINT research tools registered",
		zap.Strings("tools", []string{
			mcp.ToolOSINTSweep,
			mcp.ToolResearchAppend,
			mcp.ToolResearchGet,
		}),
		zap.Bool("sweeper_available", d.sweeper != nil),
		zap.Bool("postgres_available", d.notes != nil),
	)
}

func registerOSINTSweep(d osintSweepDeps) {
	tool := toolapi.Tool{
		Name:             mcp.ToolOSINTSweep,
		ShortDescription: "Run a native, keyless passive OSINT sweep over an engagement's in-scope domains.",
		Description: "Chain the built-in keyless recon tools (subfinder, crt.sh, waybackurls, gau; plus dig/whois in " +
			"light mode) against an engagement's in-scope domains and fold the results into the research document. " +
			"No API keys required. Every step runs through the MCP executor, so scope, ACL, approval and recording " +
			"all apply. Modes: 'passive-only' (third-party sources only — no packets to the target) and " +
			"'passive+light-active' (adds near-passive DNS/WHOIS lookups of the apex domains, then resolves the " +
			"discovered subdomains: wildcard DNS answers are dropped and addresses outside the engagement's scope are " +
			"kept as OSINT assets only). Subdomains and URLs are stored as OSINT assets; in-scope resolved IPs as " +
			"discovered hosts; WHOIS/DNS infra as research notes.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"engagement_id": map[string]interface{}{"type": "integer", "description": "Engagement to sweep; its scoped hostnames define the domains (required)."},
				"mode":          map[string]interface{}{"type": "string", "description": "Sweep mode: 'passive-only' (default) or 'passive+light-active'.", "enum": []string{osint.ModePassiveOnly, osint.ModePassiveLight}},
				"resolve_limit": map[string]interface{}{"type": "integer", "description": fmt.Sprintf("Light mode: resolve at most this many discovered subdomains, most-corroborated first (default %d).", osint.DefaultResolveLimit)},
			},
			"required": []string{"engagement_id"},
		},
	}
	d.server.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		if d.sweeper == nil {
			return errResult("osint_sweep requires the OSINT sweeper (Postgres must be configured)."), nil
		}
		engID, ok := toInt64(args["engagement_id"])
		if !ok || engID <= 0 {
			return errResult("Missing or invalid `engagement_id`."), nil
		}
		mode := strings.TrimSpace(stringArg(args["mode"]))
		if mode == "" {
			mode = osint.ModePassiveOnly
		}
		if mode != osint.ModePassiveOnly && mode != osint.ModePassiveLight {
			return errResult(fmt.Sprintf("Invalid `mode` %q. Use %q or %q.", mode, osint.ModePassiveOnly, osint.ModePassiveLight)), nil
		}

		var opts osint.SweepOptions
		if v, ok := args["resolve_limit"]; ok {
			n, ok := toInt64(v)
			if !ok || n <= 0 {
				return errResult("`resolve_limit` must be a positive integer."), nil
			}
			opts.ResolveLimit = int(n)
		}

		res, err := d.sweeper.SweepWithOptions(ctx, engID, mode, opts)
		if err != nil {
			return errResult(fmt.Sprintf("OSINT sweep failed: %v", err)), nil
		}
		return jsonResult(res), nil
	})
}

func registerResearchAppend(d osintSweepDeps) {
	tool := toolapi.Tool{
		Name:             mcp.ToolResearchAppend,
		ShortDescription: "Append a note to an engagement's research document.",
		Description: "Add a markdown note to the living research document for an engagement, under a topic. Use this to " +
			"record findings, context, manual OSINT, or analysis that should persist and render alongside the " +
			"automated sweep output. The research document is append-only.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"engagement_id": map[string]interface{}{"type": "integer", "description": "Engagement this note belongs to (required)."},
				"body":          map[string]interface{}{"type": "string", "description": "Note body, markdown (required)."},
				"topic":         map[string]interface{}{"type": "string", "description": "Topic/section to file under. Defaults to 'general'."},
				"heading":       map[string]interface{}{"type": "string", "description": "Optional heading for this note."},
			},
			"required": []string{"engagement_id", "body"},
		},
	}
	d.server.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		if d.notes == nil {
			return errResult("research_append requires Postgres."), nil
		}
		engID, ok := toInt64(args["engagement_id"])
		if !ok || engID <= 0 {
			return errResult("Missing or invalid `engagement_id`."), nil
		}
		body := strings.TrimSpace(stringArg(args["body"]))
		if body == "" {
			return errResult("Missing `body`."), nil
		}
		id, err := d.notes.Append(ctx, pgdb.ResearchNote{
			EngagementID: engID,
			Topic:        strings.TrimSpace(stringArg(args["topic"])),
			Heading:      strings.TrimSpace(stringArg(args["heading"])),
			Body:         body,
			Source:       "manual",
		})
		if err != nil {
			return errResult(fmt.Sprintf("Failed to append research note: %v", err)), nil
		}
		return jsonResult(map[string]interface{}{"id": id, "appended": true}), nil
	})
}

func registerResearchGet(d osintSweepDeps) {
	tool := toolapi.Tool{
		Name:             mcp.ToolResearchGet,
		ShortDescription: "Render an engagement's research document (OSINT assets + notes).",
		Description: "Return the living research document for an engagement: a summary of discovered OSINT assets " +
			"(subdomains, URLs, …) plus the accreted research notes, grouped by topic. Defaults to markdown; pass " +
			"format='json' for the structured rows. Filter to one topic with `topic`.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"engagement_id": map[string]interface{}{"type": "integer", "description": "Engagement whose research document to render (required)."},
				"topic":         map[string]interface{}{"type": "string", "description": "Optional: only this topic."},
				"format":        map[string]interface{}{"type": "string", "description": "'markdown' (default) or 'json'.", "enum": []string{"markdown", "json"}},
			},
			"required": []string{"engagement_id"},
		},
	}
	d.server.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		if d.notes == nil || d.assets == nil {
			return errResult("research_get requires Postgres."), nil
		}
		engID, ok := toInt64(args["engagement_id"])
		if !ok || engID <= 0 {
			return errResult("Missing or invalid `engagement_id`."), nil
		}
		topic := strings.TrimSpace(stringArg(args["topic"]))
		format := strings.ToLower(strings.TrimSpace(stringArg(args["format"])))
		if format == "" {
			format = "markdown"
		}

		notes, err := d.notes.List(ctx, engID, topic)
		if err != nil {
			return errResult(fmt.Sprintf("Failed to load research notes: %v", err)), nil
		}
		counts, err := d.assets.CountsByKind(ctx, engID)
		if err != nil {
			return errResult(fmt.Sprintf("Failed to load asset counts: %v", err)), nil
		}
		assets, err := d.assets.ListByEngagement(ctx, engID, "")
		if err != nil {
			return errResult(fmt.Sprintf("Failed to load assets: %v", err)), nil
		}
		if len(assets) > osintResearchAssetSample {
			assets = assets[:osintResearchAssetSample]
		}

		doc := osint.ResearchDoc{
			EngagementID: engID,
			Topic:        topic,
			AssetCounts:  counts,
			Assets:       assets,
			Notes:        notes,
			GeneratedAt:  time.Now(),
		}
		if d.engagements != nil {
			if eng, err := d.engagements.Get(ctx, engID); err == nil {
				doc.Name = eng.Name
				doc.Target = eng.Target
			}
		}

		if format == "json" {
			return jsonResult(map[string]interface{}{
				"engagement_id": engID,
				"name":          doc.Name,
				"target":        doc.Target,
				"asset_counts":  counts,
				"assets":        assets,
				"notes":         notes,
			}), nil
		}
		return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: osint.RenderResearchMarkdown(doc)}}}, nil
	})
}
