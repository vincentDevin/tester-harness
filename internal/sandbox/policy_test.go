package sandbox

import (
	"strings"
	"testing"
	"time"
)

func mustEvaluate(t *testing.T, s Scope, tool string, at time.Time, argv ...string) Decision {
	t.Helper()
	return s.Evaluate(Request{Tool: tool, Argv: argv, At: at})
}

// A policy carrying only the legacy allow-list must behave exactly as it did
// before B2 — every engagement scope written so far is one of these.
func TestLegacyAllowListIsUnchanged(t *testing.T) {
	s := Scope{CIDRs: []string{"10.0.0.0/24"}, Hostnames: []string{"example.com"}}
	if s.HasPolicy() {
		t.Error("a plain allow-list reports as carrying policy clauses")
	}
	if d := mustEvaluate(t, s, "nmap", time.Now(), "10.0.0.5"); !d.Allowed {
		t.Errorf("in-scope target denied: %+v", d)
	}
	if d := mustEvaluate(t, s, "nmap", time.Now(), "192.168.1.1"); d.Allowed {
		t.Error("out-of-scope target allowed")
	} else if d.Rule != RuleOutOfScope {
		t.Errorf("rule = %q, want %q", d.Rule, RuleOutOfScope)
	}
}

// The carve-out an allow-list cannot express: the whole range except one host.
func TestDenyOverridesAllow(t *testing.T) {
	s := Scope{
		CIDRs: []string{"10.0.0.0/8"},
		Deny:  &Targets{CIDRs: []string{"10.0.0.1/32"}, Hostnames: []string{"dc01.corp.local"}},
	}
	if !s.HasPolicy() {
		t.Error("a scope with a deny rule does not report as carrying policy")
	}

	if d := mustEvaluate(t, s, "nmap", time.Now(), "10.0.5.5"); !d.Allowed {
		t.Errorf("allowed target denied: %+v", d)
	}
	d := mustEvaluate(t, s, "nmap", time.Now(), "10.0.0.1")
	if d.Allowed {
		t.Fatal("an explicitly denied host inside an allowed range was permitted")
	}
	if d.Rule != RuleDenyTarget {
		t.Errorf("rule = %q, want %q", d.Rule, RuleDenyTarget)
	}
	if !strings.Contains(d.Reason, "explicitly excluded") {
		t.Errorf("reason %q does not explain that the target is excluded", d.Reason)
	}

	// Deny by hostname too, and it must beat an allow-list entry.
	s2 := Scope{Hostnames: []string{"corp.local", "dc01.corp.local"}, Deny: &Targets{Hostnames: []string{"dc01.corp.local"}}}
	if d := mustEvaluate(t, s2, "nmap", time.Now(), "dc01.corp.local"); d.Allowed {
		t.Error("deny did not override an explicit allow-list entry")
	}
}

// A malformed restriction must not silently stop restricting. A typo in a deny
// rule that removes the protection is the failure mode where an operator
// believes they are covered and is not.
func TestMalformedDenyFailsClosed(t *testing.T) {
	s := Scope{CIDRs: []string{"10.0.0.0/8"}, Deny: &Targets{CIDRs: []string{"not-a-cidr"}}}
	d := mustEvaluate(t, s, "nmap", time.Now(), "10.0.0.5")
	if d.Allowed {
		t.Fatal("a malformed deny rule was skipped, silently removing the restriction")
	}
	if !strings.Contains(d.Reason, "malformed") {
		t.Errorf("reason %q does not say the policy is malformed", d.Reason)
	}
}

func TestForbiddenToolsBeatEverything(t *testing.T) {
	s := Scope{CIDRs: []string{"10.0.0.0/8"}, ForbiddenTools: []string{"metasploit", "Hashcat"}}

	d := mustEvaluate(t, s, "metasploit", time.Now(), "10.0.0.5")
	if d.Allowed {
		t.Fatal("a forbidden tool ran against an in-scope target")
	}
	if d.Rule != RuleForbiddenTool {
		t.Errorf("rule = %q, want %q", d.Rule, RuleForbiddenTool)
	}
	// Case-insensitive: an RoE is written by a human, not a parser.
	if d := mustEvaluate(t, s, "hashcat", time.Now(), "10.0.0.5"); d.Allowed {
		t.Error("tool prohibition is case-sensitive")
	}
	if d := mustEvaluate(t, s, "nmap", time.Now(), "10.0.0.5"); !d.Allowed {
		t.Errorf("a permitted tool was blocked: %+v", d)
	}
}

func TestTimeWindows(t *testing.T) {
	utc := func(day int, hour, minute int) time.Time {
		// 2026-03-09 is a Monday.
		return time.Date(2026, 3, 9+day, hour, minute, 0, 0, time.UTC)
	}
	s := Scope{
		CIDRs:   []string{"10.0.0.0/8"},
		Windows: []Window{{Start: "22:00", End: "06:00"}}, // wraps midnight
	}

	if d := mustEvaluate(t, s, "nmap", utc(0, 23, 0), "10.0.0.5"); !d.Allowed {
		t.Errorf("23:00 denied inside a 22:00-06:00 window: %+v", d)
	}
	if d := mustEvaluate(t, s, "nmap", utc(1, 2, 0), "10.0.0.5"); !d.Allowed {
		t.Errorf("02:00 denied inside a wrapping window: %+v", d)
	}
	d := mustEvaluate(t, s, "nmap", utc(0, 12, 0), "10.0.0.5")
	if d.Allowed {
		t.Fatal("midday permitted inside a 22:00-06:00 window")
	}
	if d.Rule != RuleTimeWindow {
		t.Errorf("rule = %q, want %q", d.Rule, RuleTimeWindow)
	}
	if !strings.Contains(d.Reason, "outside the permitted testing window") {
		t.Errorf("reason %q does not explain the window", d.Reason)
	}

	// Day-restricted, non-wrapping.
	weekend := Scope{CIDRs: []string{"10.0.0.0/8"}, Windows: []Window{{Days: []string{"sat", "sun"}, Start: "00:00", End: "23:59"}}}
	if d := mustEvaluate(t, weekend, "nmap", utc(5, 12, 0), "10.0.0.5"); !d.Allowed { // Saturday
		t.Errorf("Saturday denied by a weekend window: %+v", d)
	}
	if d := mustEvaluate(t, weekend, "nmap", utc(0, 12, 0), "10.0.0.5"); d.Allowed { // Monday
		t.Error("Monday permitted by a weekend-only window")
	}
}

// A wrapping window belongs to the day it STARTS on: 01:00 Tuesday is part of
// Monday night, which is what the person who wrote the RoE meant.
func TestWrappingWindowBelongsToItsStartDay(t *testing.T) {
	s := Scope{
		CIDRs:   []string{"10.0.0.0/8"},
		Windows: []Window{{Days: []string{"mon"}, Start: "22:00", End: "06:00"}},
	}
	monday2300 := time.Date(2026, 3, 9, 23, 0, 0, 0, time.UTC)
	tuesday0100 := time.Date(2026, 3, 10, 1, 0, 0, 0, time.UTC)
	tuesday2300 := time.Date(2026, 3, 10, 23, 0, 0, 0, time.UTC)

	if d := mustEvaluate(t, s, "nmap", monday2300, "10.0.0.5"); !d.Allowed {
		t.Errorf("Monday 23:00 denied: %+v", d)
	}
	if d := mustEvaluate(t, s, "nmap", tuesday0100, "10.0.0.5"); !d.Allowed {
		t.Error("Tuesday 01:00 denied — it is part of Monday night's window")
	}
	if d := mustEvaluate(t, s, "nmap", tuesday2300, "10.0.0.5"); d.Allowed {
		t.Error("Tuesday 23:00 permitted by a Monday-only window")
	}
}

func TestMalformedWindowFailsClosed(t *testing.T) {
	for _, w := range []Window{
		{Start: "25:00", End: "06:00"},
		{Start: "22:00", End: "6pm"},
		{Start: "22:00", End: "06:00", TZ: "Mars/Olympus"},
		{Days: []string{"funday"}, Start: "22:00", End: "23:00"},
	} {
		s := Scope{CIDRs: []string{"10.0.0.0/8"}, Windows: []Window{w}}
		d := mustEvaluate(t, s, "nmap", time.Date(2026, 3, 9, 22, 30, 0, 0, time.UTC), "10.0.0.5")
		if d.Allowed {
			t.Errorf("malformed window %+v was skipped instead of denying", w)
		}
	}
}

func TestTimezoneAwareWindow(t *testing.T) {
	s := Scope{
		CIDRs:   []string{"10.0.0.0/8"},
		Windows: []Window{{Start: "09:00", End: "17:00", TZ: "America/Chicago"}},
	}
	// 15:00 UTC is 09:00 or 10:00 in Chicago depending on DST — either way,
	// inside the window; 03:00 UTC is the middle of the night there.
	if d := mustEvaluate(t, s, "nmap", time.Date(2026, 3, 9, 15, 0, 0, 0, time.UTC), "10.0.0.5"); !d.Allowed {
		t.Errorf("15:00 UTC denied by a 09:00-17:00 Chicago window: %+v", d)
	}
	if d := mustEvaluate(t, s, "nmap", time.Date(2026, 3, 9, 3, 0, 0, 0, time.UTC), "10.0.0.5"); d.Allowed {
		t.Error("03:00 UTC permitted by a 09:00-17:00 Chicago window")
	}
}

func TestRateLimiterEngagementWide(t *testing.T) {
	r := NewRateLimiter()
	limits := &RateLimits{PerMinute: 3}
	now := time.Date(2026, 3, 9, 12, 0, 0, 0, time.UTC)

	for i := 0; i < 3; i++ {
		if d := r.Allow(1, "nmap", limits, now); !d.Allowed {
			t.Fatalf("call %d denied under a limit of 3: %+v", i+1, d)
		}
	}
	d := r.Allow(1, "nmap", limits, now)
	if d.Allowed {
		t.Fatal("a 4th call passed a limit of 3")
	}
	if d.Rule != RuleRateLimit || !strings.Contains(d.Reason, "3 calls/minute") {
		t.Errorf("decision = %+v, want a rate-limit denial naming the limit", d)
	}

	// A different engagement has its own budget.
	if d := r.Allow(2, "nmap", limits, now); !d.Allowed {
		t.Error("one engagement's rate limit consumed another's budget")
	}

	// The window slides.
	if d := r.Allow(1, "nmap", limits, now.Add(61*time.Second)); !d.Allowed {
		t.Errorf("budget did not recover after a minute: %+v", d)
	}
}

func TestRateLimiterPerTool(t *testing.T) {
	r := NewRateLimiter()
	limits := &RateLimits{PerTool: map[string]int{"nmap": 1}}
	now := time.Date(2026, 3, 9, 12, 0, 0, 0, time.UTC)

	if d := r.Allow(1, "nmap", limits, now); !d.Allowed {
		t.Fatalf("first nmap denied: %+v", d)
	}
	if d := r.Allow(1, "nmap", limits, now); d.Allowed {
		t.Fatal("second nmap passed a per-tool limit of 1")
	}
	// An uncapped tool is unaffected.
	if d := r.Allow(1, "nuclei", limits, now); !d.Allowed {
		t.Errorf("an uncapped tool was rate limited: %+v", d)
	}
}

// A denied call must not consume budget it was never allowed to spend —
// otherwise a burst of rejected calls starves the ones that would have passed.
func TestDeniedCallDoesNotConsumeBudget(t *testing.T) {
	r := NewRateLimiter()
	limits := &RateLimits{PerMinute: 2, PerTool: map[string]int{"nmap": 1}}
	now := time.Date(2026, 3, 9, 12, 0, 0, 0, time.UTC)

	if d := r.Allow(1, "nmap", limits, now); !d.Allowed {
		t.Fatalf("first nmap denied: %+v", d)
	}
	// Rejected by the per-tool cap; must not spend the engagement-wide budget.
	if d := r.Allow(1, "nmap", limits, now); d.Allowed {
		t.Fatal("second nmap passed the per-tool cap")
	}
	// One engagement-wide slot should remain.
	if d := r.Allow(1, "nuclei", limits, now); !d.Allowed {
		t.Errorf("a rejected call consumed engagement-wide budget: %+v", d)
	}
}

func TestRateLimiterNilAndUnlimited(t *testing.T) {
	var nilLimiter *RateLimiter
	if d := nilLimiter.Allow(1, "nmap", &RateLimits{PerMinute: 1}, time.Now()); !d.Allowed {
		t.Error("a nil limiter denied a call")
	}
	r := NewRateLimiter()
	for i := 0; i < 50; i++ {
		if d := r.Allow(1, "nmap", nil, time.Now()); !d.Allowed {
			t.Fatal("a nil rate-limit clause denied a call")
		}
	}
}

// The limiter must not accumulate a row per engagement for the life of the
// process: once an engagement's window has fully aged out, its entry goes.
func TestRateLimiterPrunesExpiredEngagements(t *testing.T) {
	r := NewRateLimiter()
	limits := &RateLimits{PerMinute: 5}
	start := time.Date(2026, 3, 9, 12, 0, 0, 0, time.UTC)

	for id := int64(1); id <= 3; id++ {
		if d := r.Allow(id, "nmap", limits, start); !d.Allowed {
			t.Fatalf("engagement %d denied: %+v", id, d)
		}
	}
	r.mu.Lock()
	tracked := len(r.hits)
	r.mu.Unlock()
	if tracked != 3 {
		t.Fatalf("limiter tracks %d engagements, want 3", tracked)
	}

	// A later call from engagement 1, after its window aged out, must leave no
	// residue for it beyond the call just recorded.
	later := start.Add(2 * time.Minute)
	if d := r.Allow(1, "nmap", limits, later); !d.Allowed {
		t.Fatalf("call after the window aged out was denied: %+v", d)
	}

	// And a call whose buckets are all empty prunes the entry entirely: use a
	// limits value with no applicable cap so nothing is recorded.
	r.Allow(2, "nmap", &RateLimits{PerTool: map[string]int{"other": 1}}, later)
	r.mu.Lock()
	_, stillThere := r.hits[2]
	r.mu.Unlock()
	if stillThere {
		t.Error("an engagement with no recorded hits was not pruned")
	}
}

// Clause precedence: a prohibition is checked before a permission, so a
// forbidden tool aimed at a denied host reports the tool, not the host.
func TestClauseOrdering(t *testing.T) {
	s := Scope{
		CIDRs:          []string{"10.0.0.0/8"},
		Deny:           &Targets{CIDRs: []string{"10.0.0.1/32"}},
		ForbiddenTools: []string{"metasploit"},
		Windows:        []Window{{Start: "22:00", End: "23:00"}},
	}
	midday := time.Date(2026, 3, 9, 12, 0, 0, 0, time.UTC)

	if d := mustEvaluate(t, s, "metasploit", midday, "10.0.0.1"); d.Rule != RuleForbiddenTool {
		t.Errorf("rule = %q, want the tool prohibition to be reported first", d.Rule)
	}
	if d := mustEvaluate(t, s, "nmap", midday, "10.0.0.1"); d.Rule != RuleDenyTarget {
		t.Errorf("rule = %q, want the deny rule ahead of the window", d.Rule)
	}
	// In scope, permitted tool, wrong time.
	if d := mustEvaluate(t, s, "nmap", midday, "10.0.5.5"); d.Rule != RuleTimeWindow {
		t.Errorf("rule = %q, want the window denial", d.Rule)
	}
}

// A policy with no allow-list but a deny rule must still restrict. Reading
// IsEmpty as "unconstrained" would skip the deny list entirely.
func TestDenyOnlyPolicyStillRestricts(t *testing.T) {
	s := Scope{Deny: &Targets{Hostnames: []string{"prod.example.com"}}}
	if !s.IsEmpty() {
		t.Error("IsEmpty should describe the allow-list only")
	}
	if !s.HasPolicy() {
		t.Fatal("a deny-only policy reports as carrying no policy — the gate would skip it")
	}
	if d := mustEvaluate(t, s, "nmap", time.Now(), "prod.example.com"); d.Allowed {
		t.Fatal("a deny-only policy permitted its denied host")
	}
	if d := mustEvaluate(t, s, "nmap", time.Now(), "staging.example.com"); !d.Allowed {
		t.Error("a deny-only policy blocked a host it does not mention")
	}
}

// The high-risk set gates approval; removing a tool from it should be a
// deliberate change.
func TestHighRiskToolsIncludeCodeIntroducingTools(t *testing.T) {
	for _, tool := range []string{
		"exec", "tmux-send", "execute-python-script",
		"install-python-package", "create-file", "modify-file",
		"metasploit", "msfvenom", "run_exploit", "generate_payload",
	} {
		if !IsHighRiskTool(tool) {
			t.Errorf("%s must be high-risk", tool)
		}
	}
	if IsHighRiskTool("nmap") {
		t.Error("recon tools are not high-risk")
	}
}
