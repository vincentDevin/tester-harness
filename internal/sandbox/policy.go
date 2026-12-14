package sandbox

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Targets struct {
	CIDRs     []string `json:"cidrs,omitempty"`
	Hostnames []string `json:"hostnames,omitempty"`
	URLGlobs  []string `json:"url_globs,omitempty"`
}

func (t Targets) IsEmpty() bool {
	return len(t.CIDRs) == 0 && len(t.Hostnames) == 0 && len(t.URLGlobs) == 0
}

type Window struct {
	Days  []string `json:"days,omitempty"`
	Start string   `json:"start"`
	End   string   `json:"end"`
	TZ    string   `json:"tz,omitempty"`
}

type RateLimits struct {
	PerMinute int `json:"per_minute,omitempty"`

	PerTool map[string]int `json:"per_tool,omitempty"`
}

type Decision struct {
	Allowed bool

	RequiresApproval bool

	Rule string

	Reason string

	// Deviation names the category when an approval would let the call
	// stray from the signed Rules of Engagement; empty when it is on-script.
	Deviation string
}

const (
	RuleForbiddenTool = "forbidden_tool"
	RuleDenyTarget    = "deny_target"
	RuleOutOfScope    = "out_of_scope"
	RuleTimeWindow    = "time_window"
	RuleRateLimit     = "rate_limit"
)

type Request struct {
	Tool string
	Argv []string
	At   time.Time
}

func (s Scope) Evaluate(req Request) Decision {
	if d := s.authz.evaluate(req); !d.Allowed {
		return d
	}
	if d := s.evaluateSelf(req); !d.Allowed {
		return d
	}
	for _, a := range s.and {
		if d := a.Evaluate(req); !d.Allowed {
			return d
		}
	}
	return Decision{Allowed: true}
}

func (s Scope) evaluateSelf(req Request) Decision {
	if err := s.ValidateBoundaries(); err != nil {
		return Decision{Rule: RuleOutOfScope, Reason: fmt.Sprintf("scope misconfigured: %v", err)}
	}

	for _, t := range s.ForbiddenTools {
		if strings.EqualFold(strings.TrimSpace(t), strings.TrimSpace(req.Tool)) {
			return Decision{
				Rule:   RuleForbiddenTool,
				Reason: fmt.Sprintf("tool %q is forbidden by the engagement's rules of engagement", req.Tool),
			}
		}
	}

	if s.Deny != nil && !s.Deny.IsEmpty() {
		if d := s.matchDeny(*s.Deny, req.Argv); d.Rule != "" {
			return d
		}
	}

	if err := s.Allow(req.Argv); err != nil {
		return Decision{Rule: RuleOutOfScope, Reason: err.Error()}
	}

	if len(s.Windows) > 0 {
		at := req.At
		if at.IsZero() {
			at = time.Now()
		}
		if ok, reason := windowsPermit(s.Windows, at); !ok {
			return Decision{Rule: RuleTimeWindow, Reason: reason}
		}
	}

	return Decision{Allowed: true}
}

func (s Scope) matchDeny(deny Targets, argv []string) Decision {
	cidrs, bad := parseCIDRs(deny.CIDRs)
	if bad != "" {
		return Decision{
			Rule:   RuleDenyTarget,
			Reason: fmt.Sprintf("deny rule %q is malformed; refusing to act while the policy is ambiguous", bad),
		}
	}

	for _, raw := range argv {
		token := unwrapArg(raw)
		if token == "" || !isTargetishToken(token) {
			continue
		}
		host, port, isURL := extractHost(token)
		if host == "" {
			continue
		}
		if isURL && urlMatches(token, deny.URLGlobs) {
			return Decision{
				Rule:   RuleDenyTarget,
				Reason: fmt.Sprintf("URL %q is explicitly excluded by the rules of engagement", token),
			}
		}
		if hostMatches(host, deny.Hostnames, cidrs) {
			target := host
			if port != "" {
				target = host + ":" + port
			}
			return Decision{
				Rule:   RuleDenyTarget,
				Reason: fmt.Sprintf("%s is explicitly excluded by the rules of engagement", target),
			}
		}
	}
	return Decision{}
}

var weekdays = map[string]time.Weekday{
	"sun": time.Sunday, "mon": time.Monday, "tue": time.Tuesday, "wed": time.Wednesday,
	"thu": time.Thursday, "fri": time.Friday, "sat": time.Saturday,
}

func windowsPermit(windows []Window, at time.Time) (bool, string) {
	var labels []string
	for _, w := range windows {
		ok, label, err := w.contains(at)
		if err != nil {

			return false, fmt.Sprintf("testing window %q is malformed (%v); refusing to act while the policy is ambiguous", label, err)
		}
		if ok {
			return true, ""
		}
		labels = append(labels, label)
	}
	return false, fmt.Sprintf("outside the permitted testing window(s): %s (now %s)",
		strings.Join(labels, ", "), at.UTC().Format("Mon 15:04 MST"))
}

func (w Window) contains(at time.Time) (bool, string, error) {
	label := strings.TrimSpace(w.Start) + "-" + strings.TrimSpace(w.End)
	if len(w.Days) > 0 {
		label = strings.Join(w.Days, "/") + " " + label
	}
	tzName := strings.TrimSpace(w.TZ)
	if tzName == "" {
		tzName = "UTC"
	}
	label += " " + tzName

	loc, err := time.LoadLocation(tzName)
	if err != nil {
		return false, label, fmt.Errorf("unknown timezone %q", tzName)
	}
	local := at.In(loc)

	startMin, err := parseHHMM(w.Start)
	if err != nil {
		return false, label, err
	}
	endMin, err := parseHHMM(w.End)
	if err != nil {
		return false, label, err
	}

	nowMin := local.Hour()*60 + local.Minute()
	wraps := endMin <= startMin

	inTime := false
	dayOffset := 0
	switch {
	case !wraps:
		inTime = nowMin >= startMin && nowMin < endMin
	case nowMin >= startMin:
		inTime = true
	case nowMin < endMin:
		inTime = true
		dayOffset = -1
	}
	if !inTime {
		return false, label, nil
	}

	if len(w.Days) == 0 {
		return true, label, nil
	}
	want := local.AddDate(0, 0, dayOffset).Weekday()
	for _, d := range w.Days {
		wd, ok := weekdays[strings.ToLower(strings.TrimSpace(d))[:min(3, len(strings.TrimSpace(d)))]]
		if !ok {
			return false, label, fmt.Errorf("unknown day %q", d)
		}
		if wd == want {
			return true, label, nil
		}
	}
	return false, label, nil
}

func parseHHMM(s string) (int, error) {
	s = strings.TrimSpace(s)
	h, m, ok := strings.Cut(s, ":")
	if !ok {
		return 0, fmt.Errorf("time %q is not HH:MM", s)
	}
	hh, err := strconv.Atoi(h)
	if err != nil || hh < 0 || hh > 23 {
		return 0, fmt.Errorf("hour in %q is out of range", s)
	}
	mm, err := strconv.Atoi(m)
	if err != nil || mm < 0 || mm > 59 {
		return 0, fmt.Errorf("minute in %q is out of range", s)
	}
	return hh*60 + mm, nil
}

type RateLimiter struct {
	mu sync.Mutex

	hits map[int64]map[string][]time.Time
}

func NewRateLimiter() *RateLimiter {
	return &RateLimiter{hits: make(map[int64]map[string][]time.Time)}
}

func (r *RateLimiter) Allow(engagementID int64, tool string, limits *RateLimits, now time.Time) Decision {
	if r == nil || limits == nil || engagementID == 0 {
		return Decision{Allowed: true}
	}
	if now.IsZero() {
		now = time.Now()
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	buckets := r.hits[engagementID]
	if buckets == nil {
		buckets = make(map[string][]time.Time)
		r.hits[engagementID] = buckets
	}

	cutoff := now.Add(-time.Minute)
	for key, hits := range buckets {
		kept := hits[:0]
		for _, t := range hits {
			if t.After(cutoff) {
				kept = append(kept, t)
			}
		}
		if len(kept) == 0 {
			delete(buckets, key)
			continue
		}
		buckets[key] = kept
	}
	defer r.prune(engagementID, buckets)

	type check struct {
		key   string
		limit int
		label string
	}
	var checks []check
	if limits.PerMinute > 0 {
		checks = append(checks, check{key: "", limit: limits.PerMinute, label: "engagement"})
	}
	if n, ok := limits.PerTool[tool]; ok && n > 0 {
		checks = append(checks, check{key: tool, limit: n, label: "tool " + tool})
	}
	if len(checks) == 0 {
		return Decision{Allowed: true}
	}

	for _, c := range checks {
		if len(buckets[c.key]) >= c.limit {
			return Decision{
				Rule: RuleRateLimit,
				Reason: fmt.Sprintf("rate limit reached: %d calls/minute for %s (rules of engagement)",
					c.limit, c.label),
			}
		}
	}

	for _, c := range checks {
		buckets[c.key] = append(buckets[c.key], now)
	}
	return Decision{Allowed: true}
}

func (r *RateLimiter) prune(engagementID int64, buckets map[string][]time.Time) {
	for _, hits := range buckets {
		if len(hits) > 0 {
			return
		}
	}
	delete(r.hits, engagementID)
}

const RuleRequiresApproval = "requires_approval"

type ApprovalRules struct {
	Tools []string `json:"tools,omitempty"`

	Targets *Targets `json:"targets,omitempty"`

	HighRisk bool `json:"high_risk,omitempty"`
}

func (a ApprovalRules) IsEmpty() bool {
	return len(a.Tools) == 0 && (a.Targets == nil || a.Targets.IsEmpty()) && !a.HighRisk
}

var highRiskTools = map[string]struct{}{

	"metasploit": {}, "msfvenom": {}, "sqlmap": {}, "exec": {},
	"execute-python-script": {}, "pwntools": {}, "msfconsole": {},

	"run_exploit": {},

	"generate_payload": {},

	"hydra": {}, "john": {}, "hashcat": {}, "responder": {}, "netexec": {},
	"impacket": {}, "evil-winrm": {}, "crackmapexec": {},

	"tmux-send": {},

	// Plants a persistence/beacon artifact on an operator-declared box; held for
	// operator approval even though it is benign and self-cleaning.
	"beacon_test_deploy": {},

	// Invoke a gRPC or gRPC-Web method, or fuzz one with caller-supplied data;
	// either can change state or stress the target (grpc-reflect is recon-only).
	"grpc-call": {}, "grpc-web-call": {}, "grpc-fuzz": {},

	// h2-request can send arbitrary methods, paths, headers, trailers and bodies.
	"h2-request": {},

	// h2-resilience runs bounded HTTP/2 resource-exhaustion probes (rapid-reset,
	// CONTINUATION flood, HPACK abuse); approval-gated so each run is deliberately
	// authorized against a scoped target.
	"h2-resilience": {},

	// h2-smuggle probes for an HTTP/2 downgrade/desync (request smuggling);
	// detection-only, approval- and signed-RoE-class-gated.
	"h2-smuggle": {},

	// Tools that put code into the sandbox: installing a target-supplied
	// package, or writing a .pth, sitecustomize, .curlrc or git config, runs
	// that code later.
	"install-python-package": {}, "create-file": {}, "modify-file": {},
}

// HighRiskTools lists every high-risk tool name, sorted.
func HighRiskTools() []string {
	out := make([]string, 0, len(highRiskTools))
	for name := range highRiskTools {
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

func IsHighRiskTool(tool string) bool {
	_, ok := highRiskTools[strings.ToLower(strings.TrimSpace(tool))]
	return ok
}

func (s Scope) NeedsApproval(req Request) Decision {
	if d := s.needsApprovalSelf(req); d.RequiresApproval {
		return d
	}

	for _, a := range s.and {
		if d := a.NeedsApproval(req); d.RequiresApproval {
			return d
		}
	}
	return Decision{Allowed: true}
}

func (s Scope) needsApprovalSelf(req Request) Decision {
	if s.RequireApproval == nil || s.RequireApproval.IsEmpty() {
		return Decision{Allowed: true}
	}
	rules := *s.RequireApproval

	tool := strings.TrimSpace(req.Tool)
	for _, t := range rules.Tools {
		if strings.EqualFold(strings.TrimSpace(t), tool) {
			return Decision{
				RequiresApproval: true,
				Rule:             RuleRequiresApproval,
				Reason:           fmt.Sprintf("%s requires operator approval for this engagement", tool),
			}
		}
	}

	if rules.HighRisk && IsHighRiskTool(tool) {
		return Decision{
			RequiresApproval: true,
			Rule:             RuleRequiresApproval,
			Reason:           fmt.Sprintf("%s is classified high risk and requires operator approval", tool),
		}
	}

	if rules.Targets != nil && !rules.Targets.IsEmpty() {

		if d := s.matchDeny(*rules.Targets, req.Argv); d.Rule != "" {
			reason := d.Reason
			if strings.Contains(reason, "explicitly excluded by the rules of engagement") {
				reason = strings.Replace(reason,
					"is explicitly excluded by the rules of engagement",
					"requires operator approval before it may be tested", 1)
			}
			return Decision{RequiresApproval: true, Rule: RuleRequiresApproval, Reason: reason}
		}
	}

	return Decision{Allowed: true}
}
