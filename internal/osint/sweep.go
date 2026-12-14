// Package osint provides passive OSINT collection for an engagement. A Sweeper
// orchestrates keyless recon tools through the MCP server's gated executor
// (never shelling out itself) and parses their raw output into deduplicated,
// structured assets; a keyed Shodan lookup is also available. The package also
// renders an engagement's assets and research notes as a Markdown document.
package osint

// sweep.go — the passive OSINT sweep orchestrator. It mirrors
// internal/discovery.Sweeper: it never shells out itself, it drives the already
// registered keyless recon tools through mcp.Server.CallTool, so every step
// re-enters the same gated executor (scope, ACL, approval, redaction, recording)
// that any other client's call would. An OSINT sweep is therefore just a
// different step list + output parsers over identical safety plumbing.

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"

	"go.uber.org/zap"
)

// PassiveOnlyTools query third-party sources only, never the target. Their tool
// definitions are marked passive, so they may run before the engagement's Rules
// of Engagement are signed.
var PassiveOnlyTools = []string{"subfinder", "crt_sh", "waybackurls", "gau"}

// Sweep modes. passive-only touches only third-party sources (no packets to the
// target); passive+light-active adds near-passive DNS/registrar lookups of the
// in-scope apex domains. The mode is itself a scope decision.
const (
	ModePassiveOnly  = "passive-only"
	ModePassiveLight = "passive+light-active"
)

// Sweeper chains passive recon tools for an engagement's in-scope domains.
type Sweeper struct {
	server      *mcp.Server
	assets      *pgdb.OSINTAssets
	hosts       *pgdb.DiscoveredHosts
	notes       *pgdb.ResearchNotes
	engagements *pgdb.Engagements
	bus         events.Bus
	logger      *zap.Logger

	modes map[string][]string
}

func NewSweeper(server *mcp.Server, assets *pgdb.OSINTAssets, hosts *pgdb.DiscoveredHosts, notes *pgdb.ResearchNotes, engagements *pgdb.Engagements, bus events.Bus, logger *zap.Logger) *Sweeper {
	if logger == nil {
		logger = zap.NewNop()
	}
	return &Sweeper{
		server:      server,
		assets:      assets,
		hosts:       hosts,
		notes:       notes,
		engagements: engagements,
		bus:         bus,
		logger:      logger,
		modes: map[string][]string{
			ModePassiveOnly:  PassiveOnlyTools,
			ModePassiveLight: append(append([]string{}, PassiveOnlyTools...), "dns_lookup", "whois"),
		},
	}
}

// Modes lists the available sweep modes.
func (s *Sweeper) Modes() []string {
	return []string{ModePassiveOnly, ModePassiveLight}
}

type SweepResult struct {
	EngagementID int64           `json:"engagement_id"`
	Mode         string          `json:"mode"`
	Domains      []string        `json:"domains"`
	Subdomains   int             `json:"subdomains_found"`
	URLs         int             `json:"urls_found"`
	Hosts        int             `json:"hosts_resolved"`
	StepsRun     int             `json:"steps_run"`
	StepErrors   int             `json:"step_errors"`
	Steps        []OSINTStepNote `json:"steps"`
	StartedAt    time.Time       `json:"started_at"`
	FinishedAt   time.Time       `json:"finished_at"`

	// Light-mode subdomain resolution.
	SubdomainsResolved int `json:"subdomains_resolved,omitempty"`
	ResolveSkipped     int `json:"resolve_skipped_cap,omitempty"`
	WildcardFiltered   int `json:"wildcard_filtered,omitempty"`
	OutOfScopeIPs      int `json:"out_of_scope_ips,omitempty"`

	subs  map[string]map[string]bool // subdomain -> sources that found it
	scope sandbox.Scope
}

type OSINTStepNote struct {
	Tool       string `json:"tool"`
	Domain     string `json:"domain"`
	Found      int    `json:"found"`
	Error      string `json:"error,omitempty"`
	RawExcerpt string `json:"raw_excerpt,omitempty"`
}

type parsedScope struct {
	CIDRs     []string `json:"cidrs"`
	Hostnames []string `json:"hostnames"`
	URLGlobs  []string `json:"url_globs"`
}

// SweepWithOptions runs the mode's passive tool chain against the engagement's
// in-scope domains, persisting subdomains/URLs to osint_assets, resolved hosts
// to discovered_hosts, and a summary + WHOIS record to the research document.
// Light mode then resolves the discovered subdomains (see resolveSubdomains).
func (s *Sweeper) SweepWithOptions(ctx context.Context, engagementID int64, mode string, opts SweepOptions) (SweepResult, error) {
	res := SweepResult{EngagementID: engagementID, Mode: mode, StartedAt: time.Now()}

	if s.server == nil {
		return res, fmt.Errorf("osint: mcp server not configured")
	}
	tools, ok := s.modes[mode]
	if !ok {
		return res, fmt.Errorf("osint: unknown mode %q (have: %s)", mode, strings.Join(s.Modes(), ", "))
	}
	if s.engagements == nil {
		return res, fmt.Errorf("osint: engagements store not configured")
	}

	eng, err := s.engagements.Get(ctx, engagementID)
	if err != nil {
		return res, fmt.Errorf("osint: load engagement %d: %w", engagementID, err)
	}

	// Run every step under this engagement's binding so the executor's scope
	// gate and the governor apply to it, whichever path started the sweep.
	ctx, err = sandbox.BindEngagement(ctx, eng.ID, eng.TargetIDString(), eng.Target, eng.Scope, eng.BindState())
	if err != nil {
		return res, fmt.Errorf("osint: bind engagement %d: %w", engagementID, err)
	}
	res.scope, _ = sandbox.ScopeFromContext(ctx)

	domains := s.domainsFor(eng)
	if len(domains) == 0 {
		return res, fmt.Errorf("osint: engagement %d has no in-scope domains (scope.hostnames or a hostname target); passive OSINT needs at least one", engagementID)
	}
	res.Domains = domains

	for _, domain := range domains {
		for _, tool := range tools {
			sn := s.runStep(ctx, engagementID, tool, domain, &res)
			res.Steps = append(res.Steps, sn)
			res.StepsRun++
			if sn.Error != "" {
				res.StepErrors++
			}
		}
	}
	if mode == ModePassiveLight {
		s.resolveSubdomains(ctx, engagementID, res.scope, domains, opts.ResolveLimit, &res)
	}

	res.FinishedAt = time.Now()
	s.writeSummary(ctx, res)
	s.publishSweep(res)
	return res, nil
}

// domainsFor extracts the apex/hostname domains to sweep: the engagement's
// scoped hostnames, plus the engagement target when it is itself a hostname.
func (s *Sweeper) domainsFor(eng pgdb.Engagement) []string {
	var sc parsedScope
	if len(eng.Scope) > 0 && string(eng.Scope) != "null" {
		_ = json.Unmarshal(eng.Scope, &sc)
	}
	out := make([]string, 0, len(sc.Hostnames)+1)
	add := func(h string) {
		if v := normalizeHost(h); v != "" {
			out = append(out, v)
		}
	}
	for _, h := range sc.Hostnames {
		add(h)
	}
	if t := strings.TrimSpace(eng.Target); t != "" && net.ParseIP(t) == nil {
		add(t)
	}
	return dedupeFold(out)
}

func (s *Sweeper) runStep(ctx context.Context, engagementID int64, tool, domain string, res *SweepResult) OSINTStepNote {
	sn := OSINTStepNote{Tool: tool, Domain: domain}

	result, _, callErr := s.server.CallTool(ctx, tool, s.argsFor(tool, domain))
	raw := resultText(result)
	sn.RawExcerpt = excerpt(raw, 400)

	if callErr != nil {
		sn.Error = callErr.Error()
		return sn
	}
	if result != nil && result.IsError {
		sn.Error = firstLine(raw)
		return sn
	}

	sn.Found = s.ingest(ctx, engagementID, tool, domain, raw, res)
	return sn
}

func (s *Sweeper) argsFor(tool, domain string) map[string]interface{} {
	switch tool {
	case "whois":
		return map[string]interface{}{"target": domain}
	default: // subfinder, crt_sh, waybackurls, gau, dns_lookup
		return map[string]interface{}{"domain": domain}
	}
}

// ingest parses one tool's output and persists the assets it found, returning
// the count attributable to this step.
func (s *Sweeper) ingest(ctx context.Context, engagementID int64, tool, domain, raw string, res *SweepResult) int {
	switch tool {
	case "subfinder":
		return s.ingestSubdomains(ctx, engagementID, tool, domain, parseSubdomainLines(raw), res)
	case "crt_sh":
		return s.ingestSubdomains(ctx, engagementID, tool, domain, parseCrtShSubdomains(raw), res)
	case "waybackurls", "gau":
		return s.ingestURLs(ctx, engagementID, tool, domain, parseURLLines(raw), res)
	case "dns_lookup":
		return s.ingestDNS(ctx, engagementID, tool, domain, raw, res)
	case "whois":
		return s.ingestWhois(ctx, engagementID, domain, raw)
	default:
		return 0
	}
}

func (s *Sweeper) ingestSubdomains(ctx context.Context, engagementID int64, tool, domain string, subs []string, res *SweepResult) int {
	n := 0
	for _, sub := range subs {
		if !withinDomain(sub, domain) {
			continue
		}
		res.noteSubdomain(sub, tool)
		if s.assets == nil {
			continue
		}
		if _, err := s.assets.Upsert(ctx, engagementID, "subdomain", sub, "osint:"+tool); err != nil {
			s.logger.Warn("osint: upsert subdomain failed", zap.String("value", sub), zap.Error(err))
			continue
		}
		n++
		res.Subdomains++
	}
	return n
}

func (s *Sweeper) ingestURLs(ctx context.Context, engagementID int64, tool, domain string, urls []string, res *SweepResult) int {
	if s.assets == nil {
		return 0
	}
	n := 0
	for _, u := range urls {
		if _, err := s.assets.Upsert(ctx, engagementID, "url", u, "osint:"+tool); err != nil {
			s.logger.Warn("osint: upsert url failed", zap.String("value", u), zap.Error(err))
			continue
		}
		n++
		res.URLs++
		// A historical URL often reveals a subdomain we have not seen yet.
		if h := hostFromURL(u); withinDomain(h, domain) {
			res.noteSubdomain(h, tool)
			if _, err := s.assets.Upsert(ctx, engagementID, "subdomain", h, "osint:"+tool); err == nil {
				res.Subdomains++
			}
		}
	}
	return n
}

func (s *Sweeper) ingestDNS(ctx context.Context, engagementID int64, tool, domain, raw string, res *SweepResult) int {
	recs := parseDigAnswers(raw)
	ips := resolvedIPs(recs)
	n := 0
	if s.hosts != nil {
		for _, ip := range ips {
			if !ipInScope(res.scope, ip) {
				s.recordOutOfScope(ctx, engagementID, ip, res)
				continue
			}
			if _, err := s.hosts.UpsertHost(ctx, engagementID, ip, domain, "osint:"+tool); err != nil {
				s.logger.Warn("osint: upsert host failed", zap.String("ip", ip), zap.Error(err))
				continue
			}
			n++
			res.Hosts++
			s.publishHost(engagementID, ip, domain, tool)
		}
	}
	// Capture NS / MX records as a research note (not host assets).
	var infra []string
	for _, r := range recs {
		if r.Type == "NS" || r.Type == "MX" {
			infra = append(infra, r.Type+": "+r.Value)
		}
	}
	if len(infra) > 0 && s.notes != nil {
		if _, err := s.notes.Append(ctx, pgdb.ResearchNote{
			EngagementID: engagementID,
			Topic:        "dns:" + domain,
			Heading:      "DNS infrastructure (" + domain + ")",
			Body:         strings.Join(infra, "\n"),
			Source:       "osint_sweep",
		}); err != nil {
			s.logger.Warn("osint: append dns note failed", zap.String("domain", domain), zap.Error(err))
		}
	}
	return n
}

func (s *Sweeper) ingestWhois(ctx context.Context, engagementID int64, domain, raw string) int {
	if s.notes == nil {
		return 0
	}
	wf := parseWhois(raw)
	var b strings.Builder
	write := func(label, val string) {
		if strings.TrimSpace(val) != "" {
			fmt.Fprintf(&b, "- **%s:** %s\n", label, val)
		}
	}
	write("Registrar", wf.Registrar)
	write("Created", wf.Created)
	write("Expires", wf.Expires)
	if len(wf.NameServers) > 0 {
		fmt.Fprintf(&b, "- **Name servers:** %s\n", strings.Join(wf.NameServers, ", "))
	}
	if b.Len() == 0 {
		return 0
	}
	if _, err := s.notes.Append(ctx, pgdb.ResearchNote{
		EngagementID: engagementID,
		Topic:        "whois:" + domain,
		Heading:      "WHOIS registration (" + domain + ")",
		Body:         b.String(),
		Source:       "osint_sweep",
	}); err != nil {
		s.logger.Warn("osint: append whois note failed", zap.Error(err))
		return 0
	}
	return 1
}

// writeSummary appends a one-note summary of the sweep to the research document.
func (s *Sweeper) writeSummary(ctx context.Context, res SweepResult) {
	if s.notes == nil {
		return
	}
	body := fmt.Sprintf(
		"Mode `%s` over %s.\n\n- Subdomains: %d\n- URLs: %d\n- Hosts resolved: %d\n- Steps: %d (%d errors)",
		res.Mode, strings.Join(res.Domains, ", "),
		res.Subdomains, res.URLs, res.Hosts, res.StepsRun, res.StepErrors,
	)
	if res.Mode == ModePassiveLight {
		body += fmt.Sprintf(
			"\n- Subdomains resolved: %d (skipped by cap: %d, wildcard answers dropped: %d)\n- Out-of-scope addresses (kept as OSINT assets only): %d",
			res.SubdomainsResolved, res.ResolveSkipped, res.WildcardFiltered, res.OutOfScopeIPs,
		)
	}
	if _, err := s.notes.Append(ctx, pgdb.ResearchNote{
		EngagementID: res.EngagementID,
		Topic:        "osint-sweeps",
		Heading:      "OSINT sweep " + res.FinishedAt.UTC().Format(time.RFC3339),
		Body:         body,
		Source:       "osint_sweep",
	}); err != nil {
		s.logger.Warn("osint: append sweep summary failed", zap.Int64("engagement_id", res.EngagementID), zap.Error(err))
	}
}

func (s *Sweeper) publishSweep(res SweepResult) {
	if s.bus == nil {
		return
	}
	status := events.StatusCompleted
	if res.StepErrors > 0 && res.StepsRun == res.StepErrors {
		status = events.StatusFailed
	}
	s.bus.Publish(events.ActivityEvent{
		Type:         events.TypeOSINTSweep,
		Source:       events.SourceSystem,
		Status:       status,
		ToolName:     "osint",
		EngagementID: res.EngagementID,
		DurationMS:   res.FinishedAt.Sub(res.StartedAt).Milliseconds(),
		Payload: map[string]any{
			"mode":             res.Mode,
			"domains":          len(res.Domains),
			"subdomains_found": res.Subdomains,
			"urls_found":       res.URLs,
			"hosts_resolved":   res.Hosts,
			"steps_run":        res.StepsRun,
			"step_errors":      res.StepErrors,
		},
	})
}

func (s *Sweeper) publishHost(engagementID int64, address, hostname, tool string) {
	if s.bus == nil {
		return
	}
	s.bus.Publish(events.ActivityEvent{
		Type:         events.TypeDiscoveryHost,
		Source:       events.SourceSystem,
		Status:       events.StatusCompleted,
		ToolName:     "osint",
		EngagementID: engagementID,
		Payload: map[string]any{
			"address":  address,
			"hostname": hostname,
			"via":      "osint:" + tool,
		},
	})
}

func resultText(r *toolapi.ToolResult) string {
	if r == nil {
		return ""
	}
	var b strings.Builder
	for _, c := range r.Content {
		b.WriteString(c.Text)
	}
	return b.String()
}

func excerpt(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
