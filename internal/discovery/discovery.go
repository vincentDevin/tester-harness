// Package discovery runs profile-driven reconnaissance sweeps over an
// engagement's in-scope targets. A Sweeper expands a named profile (quick,
// full, web) into an ordered series of tool steps — ping sweep, port scan,
// DNS lookup, whois, web crawl — invokes them through the MCP server, filters
// targets against the engagement and sandbox scope, ingests discovered hosts
// and services into the store, and publishes progress events.
package discovery

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"

	"go.uber.org/zap"
)

type targetKind int

const (
	kindHost targetKind = iota

	kindHostname

	kindWeb
)

type step struct {
	tool    string
	kind    targetKind
	argsFor func(target string) map[string]interface{}
}

type Sweeper struct {
	server      *mcp.Server
	hosts       *pgdb.DiscoveredHosts
	engagements *pgdb.Engagements
	bus         events.Bus
	logger      *zap.Logger

	profiles map[string][]step
}

func New(server *mcp.Server, hosts *pgdb.DiscoveredHosts, engagements *pgdb.Engagements, bus events.Bus, logger *zap.Logger) *Sweeper {
	if logger == nil {
		logger = zap.NewNop()
	}
	return &Sweeper{
		server:      server,
		hosts:       hosts,
		engagements: engagements,
		bus:         bus,
		logger:      logger,
		profiles:    defaultProfiles(),
	}
}

func (s *Sweeper) Profiles() []string {
	out := make([]string, 0, len(s.profiles))
	for name := range s.profiles {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func defaultProfiles() map[string][]step {

	pingSweep := step{
		tool: "nmap-advanced",
		kind: kindHost,
		argsFor: func(t string) map[string]interface{} {
			return map[string]interface{}{"target": t, "scan_type": "-sn"}
		},
	}
	portScan := func(ports string) step {
		return step{
			tool: "nmap",
			kind: kindHost,
			argsFor: func(t string) map[string]interface{} {
				return map[string]interface{}{"target": t, "ports": ports}
			},
		}
	}
	dnsLookup := step{
		tool: "dns_lookup",
		kind: kindHostname,
		argsFor: func(t string) map[string]interface{} {
			return map[string]interface{}{"domain": t}
		},
	}
	whois := step{
		tool: "whois",
		kind: kindHostname,
		argsFor: func(t string) map[string]interface{} {
			return map[string]interface{}{"target": t}
		},
	}
	webCrawl := step{
		tool: "katana",
		kind: kindWeb,
		argsFor: func(t string) map[string]interface{} {
			return map[string]interface{}{"url": t, "depth": 2}
		},
	}

	return map[string][]step{

		"quick": {pingSweep, portScan("1-1000")},

		"full": {pingSweep, portScan("1-1024,1433,3306,3389,5432,5900,6379,8080,8443,27017"), dnsLookup, whois},

		"web": {portScan("80,443,8080,8443,8000,8888"), webCrawl},
	}
}

type SweepResult struct {
	EngagementID   int64        `json:"engagement_id"`
	Profile        string       `json:"profile"`
	HostsFound     int          `json:"hosts_found"`
	ServicesFound  int          `json:"services_found"`
	TargetsScanned int          `json:"targets_scanned"`
	TargetsSkipped int          `json:"targets_skipped"`
	StepsRun       int          `json:"steps_run"`
	StepErrors     int          `json:"step_errors"`
	Targets        []TargetNote `json:"targets"`
	StartedAt      time.Time    `json:"started_at"`
	FinishedAt     time.Time    `json:"finished_at"`
}

type TargetNote struct {
	Target   string     `json:"target"`
	InScope  bool       `json:"in_scope"`
	Hosts    int        `json:"hosts"`
	Services int        `json:"services"`
	Steps    []StepNote `json:"steps"`
}

type StepNote struct {
	Tool       string `json:"tool"`
	Hosts      int    `json:"hosts"`
	Services   int    `json:"services"`
	Error      string `json:"error,omitempty"`
	RawExcerpt string `json:"raw_excerpt,omitempty"`

	// The hosts and services this step recorded, so a sweep counts each once.
	found ingested
}

type parsedScope struct {
	CIDRs     []string `json:"cidrs"`
	Hostnames []string `json:"hostnames"`
	URLGlobs  []string `json:"url_globs"`
}

// normalized drops surrounding whitespace and empty entries.
func (sc parsedScope) normalized() parsedScope {
	clean := func(in []string) []string {
		out := make([]string, 0, len(in))
		for _, v := range in {
			if v = strings.TrimSpace(v); v != "" {
				out = append(out, v)
			}
		}
		return out
	}
	return parsedScope{CIDRs: clean(sc.CIDRs), Hostnames: clean(sc.Hostnames), URLGlobs: clean(sc.URLGlobs)}
}

func (s *Sweeper) Sweep(ctx context.Context, engagementID int64, profile string) (SweepResult, error) {
	res := SweepResult{EngagementID: engagementID, Profile: profile, StartedAt: time.Now()}

	if s.server == nil {
		return res, fmt.Errorf("discovery: mcp server not configured")
	}
	steps, ok := s.profiles[profile]
	if !ok {
		return res, fmt.Errorf("discovery: unknown profile %q (have: %s)", profile, strings.Join(s.Profiles(), ", "))
	}
	if s.engagements == nil {
		return res, fmt.Errorf("discovery: engagements store not configured")
	}

	eng, err := s.engagements.Get(ctx, engagementID)
	if err != nil {
		return res, fmt.Errorf("discovery: load engagement %d: %w", engagementID, err)
	}

	var sc parsedScope
	if len(eng.Scope) > 0 && string(eng.Scope) != "null" {
		if err := json.Unmarshal(eng.Scope, &sc); err != nil {
			return res, fmt.Errorf("discovery: parse engagement %d scope: %w", engagementID, err)
		}
	}
	sc = sc.normalized()

	gate := sandbox.Scope{CIDRs: sc.CIDRs, Hostnames: sc.Hostnames, URLGlobs: sc.URLGlobs}

	// Run every step under this engagement's binding so the executor's scope
	// gate and the governor apply to it, whichever path started the sweep.
	ctx, err = sandbox.BindEngagement(ctx, eng.ID, eng.TargetIDString(), eng.Target, eng.Scope, eng.BindState())
	if err != nil {
		return res, fmt.Errorf("discovery: bind engagement %d: %w", engagementID, err)
	}

	known := s.knownNames(ctx, engagementID)
	notesByTarget := map[string]*TargetNote{}
	foundByTarget := map[string]*ingested{}
	order := []string{}
	note := func(target string, inScope bool) *TargetNote {
		if n, ok := notesByTarget[target]; ok {
			return n
		}
		n := &TargetNote{Target: target, InScope: inScope}
		notesByTarget[target] = n
		foundByTarget[target] = newIngested()
		order = append(order, target)
		return n
	}

	for _, st := range steps {
		for _, t := range s.targetsForKind(sc, st.kind) {
			inScope := s.inScope(gate, t, st.kind)
			n := note(t, inScope)
			if !inScope {
				s.logger.Debug("discovery: target out of scope, skipping",
					zap.Int64("engagement_id", engagementID), zap.String("target", t), zap.String("tool", st.tool))
				continue
			}

			sn := s.runStep(ctx, engagementID, st, t, known)
			n.Steps = append(n.Steps, sn)
			foundByTarget[t].add(sn.found)
			res.StepsRun++
			if sn.Error != "" {
				res.StepErrors++
			}
		}
	}

	// Follow-on: fingerprint the open TCP ports this sweep found for gRPC. It
	// is best-effort — a probe that errors or comes back negative records
	// nothing — so a profile without the gRPC tools is unaffected.
	if profilesWithGRPC[profile] {
		probed := map[string]bool{}
		for _, t := range order {
			n := notesByTarget[t]
			if n == nil || !n.InScope {
				continue
			}
			s.detectGRPC(ctx, engagementID, gate, foundByTarget[t], n, probed)
		}
	}

	all := newIngested()
	for _, t := range order {
		n := notesByTarget[t]
		found := foundByTarget[t]
		n.Hosts, n.Services = len(found.hosts), len(found.services)
		res.Targets = append(res.Targets, *n)
		if !n.InScope {
			res.TargetsSkipped++
			continue
		}
		if len(n.Steps) > 0 {
			res.TargetsScanned++
		}
		all.add(*found)
	}
	res.HostsFound, res.ServicesFound = len(all.hosts), len(all.services)
	res.FinishedAt = time.Now()

	s.publishSweep(res)
	return res, nil
}

// targetsForKind returns the concrete targets a step of kind runs against,
// each once. Scope entries that are patterns rather than targets (a .suffix
// hostname, a wildcard) are not scanned; a port in a hostname entry is kept
// only for the web crawl.
func (s *Sweeper) targetsForKind(sc parsedScope, kind targetKind) []string {
	out := []string{}
	seen := map[string]bool{}
	add := func(t string) {
		if t != "" && !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	switch kind {
	case kindHostname:
		for _, h := range sc.Hostnames {
			add(concreteHost(h))
		}
	case kindWeb:
		for _, g := range sc.URLGlobs {
			add(urlFromGlob(g))
		}
		for _, h := range sc.Hostnames {
			if concreteHost(h) != "" {
				add("http://" + strings.TrimSpace(h))
			}
		}
	default:
		for _, c := range sc.CIDRs {
			add(c)
		}
		for _, h := range sc.Hostnames {
			add(concreteHost(h))
		}
	}
	return out
}

// concreteHost is the host a hostname scope entry names, or "" when the entry
// is a pattern (.example.com, *.example.com) rather than one host.
func concreteHost(entry string) string {
	h := strings.TrimSpace(entry)
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	if h == "" || strings.HasPrefix(h, ".") || strings.ContainsAny(h, "*?[") {
		return ""
	}
	return h
}

// inScope reports whether target lies in gate: a CIDR target must fit inside
// one of the allowed ranges, anything else must pass the sandbox gate.
func (s *Sweeper) inScope(gate sandbox.Scope, target string, _ targetKind) bool {
	if _, _, err := net.ParseCIDR(target); err == nil {
		return gate.AllowsNetwork(target)
	}
	return gate.Allow([]string{target}) == nil
}

func (s *Sweeper) runStep(ctx context.Context, engagementID int64, st step, target string, known map[string]bool) StepNote {
	sn := StepNote{Tool: st.tool}

	result, _, callErr := s.server.CallTool(ctx, st.tool, st.argsFor(target))

	raw := resultText(result)
	sn.RawExcerpt = excerpt(raw, 600)

	if callErr != nil {
		sn.Error = callErr.Error()
		return sn
	}
	if result != nil && result.IsError {
		// A failed step proves nothing about the target: record nothing.
		sn.Error = firstLine(raw)
		if sn.Error == "" {
			sn.Error = "tool returned an error result"
		}
		return sn
	}

	sn.found = s.ingest(ctx, engagementID, st.tool, target, raw, known)
	sn.Hosts, sn.Services = len(sn.found.hosts), len(sn.found.services)
	return sn
}

// ingested is the set of hosts and services a step recorded.
type ingested struct {
	hosts    map[string]bool
	services map[string]bool
	// openTCP lists the open TCP services recorded (address + port) so a
	// follow-on phase can probe them — e.g. gRPC detection — without
	// re-parsing the tool output.
	openTCP []svcRef
}

// svcRef points at one open service the sweep found: an address and a port.
type svcRef struct {
	addr string
	port int
}

func newIngested() *ingested {
	return &ingested{hosts: map[string]bool{}, services: map[string]bool{}}
}

func (i *ingested) add(o ingested) {
	for k := range o.hosts {
		i.hosts[k] = true
	}
	for k := range o.services {
		i.services[k] = true
	}
	i.openTCP = append(i.openTCP, o.openTCP...)
}

// knownNames are the addresses and hostnames the engagement has already
// recorded, lower-cased.
func (s *Sweeper) knownNames(ctx context.Context, engagementID int64) map[string]bool {
	known := map[string]bool{}
	if s.hosts == nil {
		return known
	}
	hosts, err := s.hosts.ListByEngagement(ctx, engagementID)
	if err != nil {
		s.logger.Warn("discovery: list known hosts failed", zap.Int64("engagement_id", engagementID), zap.Error(err))
		return known
	}
	for _, h := range hosts {
		known[strings.ToLower(h.Address)] = true
		if h.Hostname != "" {
			known[strings.ToLower(h.Hostname)] = true
		}
	}
	return known
}

// ingest records the hosts and services in a step's output. When the output
// names none, the step's own target is recorded, since the tool reached it,
// unless it is a hostname already recorded under an address. known collects
// every name recorded.
func (s *Sweeper) ingest(ctx context.Context, engagementID int64, tool, target, raw string, known map[string]bool) ingested {
	out := *newIngested()
	if s.hosts == nil {
		return out
	}

	found := parseHosts(raw)

	if len(found) == 0 {
		addr, host := bareTarget(target)
		if addr != "" || (host != "" && !known[strings.ToLower(host)]) {
			found = []parsedHost{{address: addr, hostname: host}}
		}
	}

	for _, ph := range found {
		addr := ph.address
		if addr == "" {
			addr = ph.hostname
		}
		if addr == "" {
			continue
		}
		hostID, err := s.hosts.UpsertHost(ctx, engagementID, addr, ph.hostname, "discovery:"+tool)
		if err != nil {
			s.logger.Warn("discovery: upsert host failed",
				zap.Int64("engagement_id", engagementID), zap.String("address", addr), zap.Error(err))
			continue
		}
		out.hosts[addr] = true
		known[strings.ToLower(addr)] = true
		if ph.hostname != "" {
			known[strings.ToLower(ph.hostname)] = true
		}
		s.publishHost(engagementID, addr, ph.hostname, tool)

		for _, sv := range ph.services {
			if _, err := s.hosts.UpsertService(ctx, hostID, sv.port, sv.proto, sv.service, sv.version, sv.banner); err != nil {
				s.logger.Warn("discovery: upsert service failed",
					zap.Int64("engagement_id", engagementID), zap.Int("port", sv.port), zap.Error(err))
				continue
			}
			out.services[fmt.Sprintf("%s %d/%s", addr, sv.port, sv.proto)] = true
			if strings.EqualFold(sv.proto, "tcp") {
				out.openTCP = append(out.openTCP, svcRef{addr: addr, port: sv.port})
			}
		}
	}
	return out
}

// profilesWithGRPC names the sweep profiles that fingerprint discovered open
// TCP ports for gRPC. Only the full profile does; quick and web do not.
var profilesWithGRPC = map[string]bool{"full": true}

// reGRPCService matches a fully-qualified gRPC service name (a dotted
// identifier), so grpc-reflect's service list is kept while its "reflection not
// supported" message and other prose are dropped.
var reGRPCService = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+$`)

// grpcProbeResult is the subset of grpc-probe's JSON output the sweep reads.
type grpcProbeResult struct {
	GRPC bool `json:"grpc"`
	H2C  bool `json:"h2c"`
}

// detectGRPC fingerprints each open TCP service found for this target. For one
// that speaks gRPC (grpc-probe needs no reflection) it enumerates the services
// with grpc-reflect when the server allows it, and refines the stored service
// to "grpc" with the reflected names as its banner. Probing is scope-gated and
// best-effort: a missing tool, an error or a negative probe records nothing, so
// a sweep without the gRPC tools is unaffected. probed dedupes host:port across
// targets within one sweep.
func (s *Sweeper) detectGRPC(ctx context.Context, engagementID int64, gate sandbox.Scope, found *ingested, note *TargetNote, probed map[string]bool) {
	if s.server == nil || s.hosts == nil || found == nil {
		return
	}
	for _, ref := range found.openTCP {
		if ref.addr == "" || ref.port <= 0 {
			continue
		}
		hostPort := net.JoinHostPort(ref.addr, strconv.Itoa(ref.port))
		if probed[hostPort] {
			continue
		}
		probed[hostPort] = true

		// Only probe a host:port the engagement's scope still allows.
		if gate.Allow([]string{hostPort}) != nil {
			continue
		}

		probe, ok := s.grpcProbe(ctx, hostPort)
		if !ok || !probe.GRPC {
			continue
		}

		banner := s.grpcReflect(ctx, hostPort, probe.H2C)

		hostID, err := s.hosts.UpsertHost(ctx, engagementID, ref.addr, "", "discovery:grpc-probe")
		if err != nil {
			s.logger.Warn("discovery: upsert host for gRPC failed",
				zap.Int64("engagement_id", engagementID), zap.String("address", ref.addr), zap.Error(err))
			continue
		}
		if _, err := s.hosts.UpsertService(ctx, hostID, ref.port, "tcp", "grpc", "", banner); err != nil {
			s.logger.Warn("discovery: record gRPC service failed",
				zap.Int64("engagement_id", engagementID), zap.Int("port", ref.port), zap.Error(err))
			continue
		}

		detail := "gRPC detected"
		if banner != "" {
			detail = "gRPC: " + banner
		}
		note.Steps = append(note.Steps, StepNote{Tool: "grpc-probe", RawExcerpt: excerpt(detail, 200)})
	}
}

// grpcProbe fingerprints host:port with grpc-probe: over TLS first, without
// verifying the certificate (a fingerprint needs no trust, and a self-signed
// target is still a target), then, when TLS finds no gRPC, over cleartext
// HTTP/2. It reports the first verdict that is gRPC.
func (s *Sweeper) grpcProbe(ctx context.Context, hostPort string) (grpcProbeResult, bool) {
	for _, transport := range []string{"insecure", "plaintext"} {
		res, _, err := s.server.CallTool(ctx, "grpc-probe", map[string]interface{}{"target": hostPort, transport: true})
		if err != nil || res == nil || res.IsError {
			continue
		}
		var out grpcProbeResult
		if err := json.Unmarshal([]byte(resultText(res)), &out); err == nil && out.GRPC {
			return out, true
		}
	}
	return grpcProbeResult{}, false
}

// grpcReflect lists a gRPC endpoint's services via grpc-reflect and returns them
// as a comma-separated banner. A server that turns reflection off gets a
// banner saying its schema is needed; anything else unavailable is "". It uses
// the transport the probe found gRPC on: cleartext h2c, or TLS without
// verifying the certificate.
func (s *Sweeper) grpcReflect(ctx context.Context, hostPort string, h2c bool) string {
	args := map[string]interface{}{"target": hostPort, "insecure": true}
	if h2c {
		args = map[string]interface{}{"target": hostPort, "plaintext": true}
	}
	res, _, err := s.server.CallTool(ctx, "grpc-reflect", args)
	if err != nil || res == nil || res.IsError {
		return ""
	}
	text := resultText(res)
	if names := parseGRPCServiceNames(text); names != "" {
		return names
	}
	if strings.Contains(text, "does not support the reflection API") {
		return reflectionDisabled
	}
	return ""
}

// reflectionDisabled is the banner of a gRPC service whose reflection is
// off: its schema has to come from elsewhere.
const reflectionDisabled = "reflection disabled; supply a descriptor set (grpc-reflect protoset or proto)"

// parseGRPCServiceNames keeps the fully-qualified service names from
// grpc-reflect's list output, dropping any error or status line, and joins them
// into a banner.
func parseGRPCServiceNames(raw string) string {
	var names []string
	for _, line := range strings.Split(raw, "\n") {
		if line = strings.TrimSpace(line); reGRPCService.MatchString(line) {
			names = append(names, line)
		}
	}
	return excerpt(strings.Join(names, ", "), 500)
}

type parsedService struct {
	port    int
	proto   string
	service string
	version string
	banner  string
}

type parsedHost struct {
	address  string
	hostname string
	services []parsedService
}

var (
	reScanReport = regexp.MustCompile(`(?i)nmap scan report for\s+(\S+?)(?:\s+\(([0-9a-fA-F:.]+)\))?\s*$`)

	rePortLine = regexp.MustCompile(`(?i)^\s*(\d{1,5})/(tcp|udp)\s+open\s+(\S+)(?:\s+(.*))?$`)
)

func parseHosts(raw string) []parsedHost {
	var hosts []parsedHost
	var cur *parsedHost

	for _, line := range strings.Split(raw, "\n") {
		if m := reScanReport.FindStringSubmatch(line); m != nil {
			name, ip := strings.TrimSpace(m[1]), strings.TrimSpace(m[2])
			h := parsedHost{}
			switch {
			case ip != "":
				h.address = ip
				if net.ParseIP(name) == nil {
					h.hostname = name
				}
			case net.ParseIP(name) != nil:
				h.address = name
			default:
				h.hostname = name
			}
			hosts = append(hosts, h)
			cur = &hosts[len(hosts)-1]
			continue
		}
		if cur == nil {
			continue
		}
		if m := rePortLine.FindStringSubmatch(line); m != nil {
			port, err := strconv.Atoi(m[1])
			if err != nil || port < 1 || port > 65535 {
				continue
			}
			sv := parsedService{
				port:    port,
				proto:   strings.ToLower(m[2]),
				service: strings.TrimSpace(m[3]),
				version: strings.TrimSpace(m[4]),
			}
			cur.services = append(cur.services, sv)
		}
	}
	return hosts
}

func bareTarget(target string) (address, hostname string) {
	t := strings.TrimSpace(target)
	if t == "" {
		return "", ""
	}
	if _, _, err := net.ParseCIDR(t); err == nil {
		return "", ""
	}

	if i := strings.Index(t, "://"); i >= 0 {
		t = t[i+3:]
		if j := strings.IndexAny(t, "/?#"); j >= 0 {
			t = t[:j]
		}
	}
	if strings.ContainsAny(t, "*?") {
		return "", ""
	}

	if host, _, err := net.SplitHostPort(t); err == nil {
		t = host
	}
	if t == "" {
		return "", ""
	}
	if net.ParseIP(t) != nil {
		return t, ""
	}
	return "", t
}

// urlFromGlob is the crawl seed for a URL glob: the glob up to its trailing
// wildcard. A glob with a wildcard anywhere else names no URL to start from,
// so it yields "".
func urlFromGlob(glob string) string {
	g := strings.TrimRight(strings.TrimSpace(glob), "*")
	if g == "" || strings.ContainsAny(g, "*?[") {
		return ""
	}
	if !strings.Contains(g, "://") {
		g = "http://" + g
	}
	return g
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
		Type:         events.TypeDiscoverySweep,
		Source:       events.SourceSystem,
		Status:       status,
		ToolName:     "discovery",
		EngagementID: res.EngagementID,
		DurationMS:   res.FinishedAt.Sub(res.StartedAt).Milliseconds(),
		Payload: map[string]any{
			"profile":         res.Profile,
			"hosts_found":     res.HostsFound,
			"services_found":  res.ServicesFound,
			"targets_scanned": res.TargetsScanned,
			"targets_skipped": res.TargetsSkipped,
			"steps_run":       res.StepsRun,
			"step_errors":     res.StepErrors,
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
		ToolName:     "discovery",
		EngagementID: engagementID,
		Payload: map[string]any{
			"address":  address,
			"hostname": hostname,
			"via":      tool,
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

// excerpt shortens s to at most n bytes without splitting a character.
func excerpt(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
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
