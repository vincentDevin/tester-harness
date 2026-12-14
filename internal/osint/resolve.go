package osint

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"sort"
	"strings"

	"tester-harness/internal/sandbox"

	"go.uber.org/zap"
)

// DefaultResolveLimit caps how many discovered subdomains a light sweep resolves.
const DefaultResolveLimit = 500

// wildcardProbePrefix starts the random label resolved to detect wildcard DNS.
const wildcardProbePrefix = "wc-probe-"

// assetOutOfScopeIP is the OSINT asset kind for a resolved address outside the
// engagement's scope: recorded for the operator, never handed to active tools.
const assetOutOfScopeIP = "ip_out_of_scope"

// SweepOptions tunes a sweep.
type SweepOptions struct {
	// ResolveLimit caps subdomain resolution in light mode; <= 0 means DefaultResolveLimit.
	ResolveLimit int
}

// noteSubdomain records that a source found a subdomain during this sweep.
func (r *SweepResult) noteSubdomain(sub, tool string) {
	if r.subs == nil {
		r.subs = map[string]map[string]bool{}
	}
	if r.subs[sub] == nil {
		r.subs[sub] = map[string]bool{}
	}
	r.subs[sub][tool] = true
}

// planResolution orders the sweep's subdomains for resolution, most-corroborated
// first (found by more sources), then by name, skipping the apex domains (they
// are resolved by the apex step), and applies the cap.
func planResolution(subs map[string]map[string]bool, apexes []string, limit int) (selected []string, skipped int) {
	if limit <= 0 {
		limit = DefaultResolveLimit
	}
	apex := map[string]bool{}
	for _, d := range apexes {
		apex[d] = true
	}
	for sub := range subs {
		if !apex[sub] {
			selected = append(selected, sub)
		}
	}
	sort.Slice(selected, func(i, j int) bool {
		a, b := len(subs[selected[i]]), len(subs[selected[j]])
		if a != b {
			return a > b
		}
		return selected[i] < selected[j]
	})
	if len(selected) > limit {
		skipped = len(selected) - limit
		selected = selected[:limit]
	}
	return selected, skipped
}

// apexFor returns the longest apex domain the host falls under, or "".
func apexFor(host string, apexes []string) string {
	best := ""
	for _, d := range apexes {
		if withinDomain(host, d) && len(d) > len(best) {
			best = d
		}
	}
	return best
}

// ipInScope reports whether a resolved address may become a discovered host.
// A deny CIDR always excludes it. With allow CIDRs in scope the address must
// fall inside one; a scope with no CIDRs (hostname-scoped) has no address
// boundary to check, so it is kept, reached through an in-scope name.
func ipInScope(sc sandbox.Scope, ip string) bool {
	addr := net.ParseIP(ip)
	if addr == nil {
		return false
	}
	if sc.Deny != nil && inAnyCIDR(addr, sc.Deny.CIDRs) {
		return false
	}
	if len(sc.CIDRs) == 0 {
		return true
	}
	return inAnyCIDR(addr, sc.CIDRs)
}

func inAnyCIDR(addr net.IP, cidrs []string) bool {
	for _, c := range cidrs {
		if _, n, err := net.ParseCIDR(strings.TrimSpace(c)); err == nil && n.Contains(addr) {
			return true
		}
		if ip := net.ParseIP(strings.TrimSpace(c)); ip != nil && ip.Equal(addr) {
			return true
		}
	}
	return false
}

// onlyWildcard reports whether every resolved address is a wildcard answer.
func onlyWildcard(ips []string, wildcard map[string]bool) bool {
	if len(wildcard) == 0 || len(ips) == 0 {
		return false
	}
	for _, ip := range ips {
		if !wildcard[ip] {
			return false
		}
	}
	return true
}

func randomLabel() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// lookup resolves one name through the gated dns_lookup tool.
func (s *Sweeper) lookup(ctx context.Context, name string) ([]string, error) {
	result, _, err := s.server.CallTool(ctx, "dns_lookup", map[string]interface{}{"domain": name})
	if err != nil {
		return nil, err
	}
	raw := resultText(result)
	if result != nil && result.IsError {
		return nil, fmt.Errorf("%s", firstLine(raw))
	}
	return resolvedIPs(parseDigAnswers(raw)), nil
}

// resolveSubdomains resolves the subdomains this sweep found (light mode):
// wildcard apexes are probed first so their catch-all answers can be dropped,
// in-scope addresses become discovered hosts, and out-of-scope ones are kept
// as OSINT assets only. It reports one summary step.
func (s *Sweeper) resolveSubdomains(ctx context.Context, engagementID int64, sc sandbox.Scope, apexes []string, limit int, res *SweepResult) {
	selected, skipped := planResolution(res.subs, apexes, limit)
	res.ResolveSkipped = skipped
	if len(selected) == 0 {
		return
	}

	wildcards := map[string]map[string]bool{}
	note := OSINTStepNote{Tool: "dns_lookup", Domain: fmt.Sprintf("%d discovered subdomains", len(selected))}
	failed := 0
	for _, apex := range apexes {
		res.StepsRun++
		ips, err := s.lookup(ctx, wildcardProbePrefix+randomLabel()+"."+apex)
		if err != nil {
			failed++
			continue
		}
		if len(ips) > 0 {
			set := map[string]bool{}
			for _, ip := range ips {
				set[ip] = true
			}
			wildcards[apex] = set
		}
	}

	for _, sub := range selected {
		res.StepsRun++
		ips, err := s.lookup(ctx, sub)
		if err != nil {
			failed++
			continue
		}
		if len(ips) == 0 {
			continue
		}
		if onlyWildcard(ips, wildcards[apexFor(sub, apexes)]) {
			res.WildcardFiltered++
			continue
		}
		res.SubdomainsResolved++
		for _, ip := range ips {
			if ipInScope(sc, ip) {
				note.Found += s.recordHost(ctx, engagementID, ip, sub, res)
			} else {
				s.recordOutOfScope(ctx, engagementID, ip, res)
			}
		}
	}
	if failed > 0 {
		res.StepErrors += failed
		note.Error = fmt.Sprintf("%d of %d lookups failed", failed, len(selected)+len(apexes))
	}
	res.Steps = append(res.Steps, note)
}

// recordHost stores an in-scope resolution as a discovered host.
func (s *Sweeper) recordHost(ctx context.Context, engagementID int64, ip, hostname string, res *SweepResult) int {
	if s.hosts == nil {
		return 0
	}
	if _, err := s.hosts.UpsertHost(ctx, engagementID, ip, hostname, "osint:dns_lookup"); err != nil {
		s.logger.Warn("osint: upsert host failed", zap.String("ip", ip), zap.Error(err))
		return 0
	}
	res.Hosts++
	s.publishHost(engagementID, ip, hostname, "dns_lookup")
	return 1
}

// recordOutOfScope keeps an out-of-scope resolution as an OSINT asset only.
func (s *Sweeper) recordOutOfScope(ctx context.Context, engagementID int64, ip string, res *SweepResult) {
	res.OutOfScopeIPs++
	if s.assets == nil {
		return
	}
	if _, err := s.assets.Upsert(ctx, engagementID, assetOutOfScopeIP, ip, "osint:dns_lookup"); err != nil {
		s.logger.Warn("osint: upsert out-of-scope ip failed", zap.String("ip", ip), zap.Error(err))
	}
}
