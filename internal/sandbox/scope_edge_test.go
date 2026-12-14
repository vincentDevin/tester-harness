package sandbox

import (
	"context"
	"errors"
	"os/exec"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestScopeAllowTable(t *testing.T) {
	t.Parallel()
	sc := Scope{
		CIDRs:     []string{"192.0.2.0/24", " 198.51.100.7 ", "", "2001:db8::/32"},
		Hostnames: []string{"app.example.com:8443", ".corp.example.com", "203.0.113.5"},
		URLGlobs:  []string{"https://api.example.com/v1/*"},
	}
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"cidr member", []string{"192.0.2.10"}, ""},
		{"bare ip entry", []string{"198.51.100.7"}, ""},
		{"ipv6 member", []string{"2001:db8::1"}, ""},
		{"ipv6 outside", []string{"2001:db9::1"}, "out-of-scope target: 2001:db9::1"},
		{"ip listed as hostname", []string{"203.0.113.5"}, ""},
		{"ip outside", []string{"203.0.113.6"}, "out-of-scope target: 203.0.113.6"},
		{"host with entry port", []string{"app.example.com"}, ""},
		{"case-insensitive host", []string{"APP.Example.com"}, ""},
		{"wildcard subdomain", []string{"a.b.corp.example.com"}, ""},
		{"host:port outside", []string{"evil.example.net:80"}, "out-of-scope target: evil.example.net:80"},
		{"url glob match", []string{"https://api.example.com/v1/users"}, ""},
		{"url glob miss, host out", []string{"https://api.example.com/v2/users"}, "out-of-scope URL"},
		{"url host in scope", []string{"https://app.example.com/anything"}, ""},
		{"url with port", []string{"http://192.0.2.1:8080/x"}, ""},
		{"url outside", []string{"http://203.0.113.99/"}, "out-of-scope URL"},
		{"flag=value target", []string{"--target=203.0.113.99"}, "out-of-scope target"},
		{"flag=value url", []string{"--url=https://app.example.com/x"}, ""},
		{"quoted target", []string{`"203.0.113.99"`}, "out-of-scope target"},
		{"bare flag", []string{"-sV", "--open"}, ""},
		{"empty and blank", []string{"", "   "}, ""},
		{"non-target words", []string{"scan", "a b.c"}, ""},
		{"unparsable url ignored", []string{"http://"}, ""},
		{"illegal hostname chars", []string{"a$b.example.net"}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := sc.Allow(tc.args)
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("Allow(%v) = %v, want allowed", tc.args, err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("Allow(%v) = %v, want error containing %q", tc.args, err, tc.want)
			}
		})
	}
}

func TestScopeAllowBadCIDRFailsClosed(t *testing.T) {
	t.Parallel()
	sc := Scope{CIDRs: []string{"192.0.2.0/24", "not-a-cidr"}}
	err := sc.Allow([]string{"192.0.2.1"})
	if err == nil || !strings.Contains(err.Error(), `invalid CIDR "not-a-cidr"`) {
		t.Fatalf("err = %v", err)
	}
}

func TestScopeIntersectFailsClosedWithoutAllowList(t *testing.T) {
	t.Parallel()
	eff := Scope{Hostnames: []string{"example.com"}}.intersect(Scope{})
	d := eff.Evaluate(Request{Tool: "curl", Argv: []string{"example.com"}})
	if d.Allowed || d.Rule != RuleOutOfScope || !strings.Contains(d.Reason, "failing closed") {
		t.Fatalf("decision = %+v", d)
	}
}

func TestScopeIntersectMergesBoundedHopAndRateLimits(t *testing.T) {
	t.Parallel()
	sandbox := Scope{
		CIDRs:      []string{"192.0.2.0/24"},
		BoundedHop: &Targets{CIDRs: []string{"198.51.100.0/24"}, Hostnames: []string{"hop.example.com"}, URLGlobs: []string{"https://hop.example.com/*"}},
		RateLimits: &RateLimits{PerMinute: 10, PerTool: map[string]int{"nmap": 5, "curl": 0}},
		DryRun:     true,
	}
	eng := Scope{
		Hostnames:  []string{"example.com"},
		RateLimits: &RateLimits{PerMinute: 30, PerTool: map[string]int{"nmap": 20, "ffuf": 3}},
	}
	eff := eng.intersect(sandbox)
	if !eff.DryRun {
		t.Fatal("sandbox DryRun not inherited")
	}
	want := &RateLimits{PerMinute: 10, PerTool: map[string]int{"nmap": 5, "curl": 0, "ffuf": 3}}
	if !reflect.DeepEqual(eff.RateLimits, want) {
		t.Fatalf("limits = %+v, want %+v", eff.RateLimits, want)
	}
	if !eff.HasPolicy() {
		t.Fatal("intersected scope reports no policy")
	}
	if d := eff.Evaluate(Request{Argv: []string{"198.51.100.4"}}); d.Allowed {
		t.Fatalf("hop address passed the engagement allow-list: %+v", d)
	}
	if got := minRateLimits(nil, want); got != want {
		t.Fatal("nil engagement limits should yield the sandbox's")
	}
	if got := minRateLimits(want, nil); got != want {
		t.Fatal("nil sandbox limits should yield the engagement's")
	}
	if got := minRateLimits(&RateLimits{PerMinute: 4}, &RateLimits{}); got.PerMinute != 4 || got.PerTool != nil {
		t.Fatalf("got %+v", got)
	}
}

func TestScopeAllowsNetwork(t *testing.T) {
	t.Parallel()
	sc := Scope{CIDRs: []string{"192.0.2.0/24", "2001:db8::/32"}}
	for cidr, want := range map[string]bool{
		"192.0.2.0/25":    true,
		"192.0.2.0/24":    true,
		"192.0.0.0/16":    false,
		"198.51.100.0/24": false,
		"2001:db8:1::/48": true,
		"nope":            false,
	} {
		if got := sc.AllowsNetwork(cidr); got != want {
			t.Errorf("AllowsNetwork(%q) = %v, want %v", cidr, got, want)
		}
	}
	if (Scope{CIDRs: []string{"junk"}}).AllowsNetwork("192.0.2.0/24") {
		t.Error("a malformed allow-list entry must not allow anything")
	}
}

func TestDenyTable(t *testing.T) {
	t.Parallel()
	sc := Scope{
		Hostnames: []string{".example.com", "192.0.2.0"},
		CIDRs:     []string{"192.0.2.0/24"},
		Deny: &Targets{
			CIDRs:     []string{"192.0.2.128/25"},
			Hostnames: []string{"admin.example.com"},
			URLGlobs:  []string{"https://www.example.com/admin/*"},
		},
	}
	cases := []struct {
		name string
		argv []string
		deny bool
		sub  string
	}{
		{"denied cidr", []string{"192.0.2.200"}, true, "192.0.2.200 is explicitly excluded"},
		{"denied host with port", []string{"admin.example.com:8080"}, true, "admin.example.com:8080 is explicitly"},
		{"denied url glob", []string{"https://www.example.com/admin/users"}, true, `URL "https://www.example.com/admin/users"`},
		{"allowed url off glob", []string{"https://www.example.com/home"}, false, ""},
		{"allowed ip", []string{"192.0.2.10"}, false, ""},
		{"flags and blanks skipped", []string{"-v", "", "scan"}, false, ""},
		{"unparsable url skipped", []string{"http://"}, false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d := sc.Evaluate(Request{Tool: "curl", Argv: tc.argv})
			if tc.deny {
				if d.Allowed || d.Rule != RuleDenyTarget || !strings.Contains(d.Reason, tc.sub) {
					t.Fatalf("decision = %+v", d)
				}
				return
			}
			if !d.Allowed {
				t.Fatalf("decision = %+v", d)
			}
		})
	}
}

func TestEvaluateDenyBeatsAndChain(t *testing.T) {
	t.Parallel()
	eng := Scope{Hostnames: []string{"example.com"}}
	sandboxScope := Scope{Hostnames: []string{"example.com"}, ForbiddenTools: []string{" Hydra "}}
	eff := eng.intersect(sandboxScope)
	d := eff.Evaluate(Request{Tool: "hydra", Argv: []string{"example.com"}})
	if d.Allowed || d.Rule != RuleForbiddenTool {
		t.Fatalf("decision = %+v", d)
	}
	if d := eff.Evaluate(Request{Tool: "nmap", Argv: []string{"example.com"}}); !d.Allowed {
		t.Fatalf("decision = %+v", d)
	}
}

func TestWindowEdgeCases(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 3, 4, 10, 30, 0, 0, time.UTC)
	for name, w := range map[string]Window{
		"bad day":    {Days: []string{"funday"}, Start: "09:00", End: "17:00"},
		"bad start":  {Start: "9", End: "17:00"},
		"bad hour":   {Start: "25:00", End: "17:00"},
		"bad minute": {Start: "09:00", End: "17:99"},
		"non-number": {Start: "ab:cd", End: "17:00"},
		"bad end":    {Start: "09:00", End: "x"},
		"bad zone":   {Start: "09:00", End: "17:00", TZ: "Not/AZone"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			sc := Scope{Windows: []Window{w}}
			d := sc.Evaluate(Request{Tool: "nmap", At: at})
			if d.Allowed || d.Rule != RuleTimeWindow || !strings.Contains(d.Reason, "malformed") {
				t.Fatalf("decision = %+v", d)
			}
		})
	}
	if _, err := parseHHMM(" 07:05 "); err != nil {
		t.Fatalf("parseHHMM: %v", err)
	}
	if _, err := parseHHMM("0705"); err == nil {
		t.Fatal("parseHHMM accepted a value without a colon")
	}
	sc := Scope{Windows: []Window{{Start: "00:00", End: "23:59"}}}
	if d := sc.Evaluate(Request{Tool: "nmap"}); !d.Allowed && !strings.Contains(d.Reason, "outside") {
		t.Fatalf("decision = %+v", d)
	}
}

func TestNeedsApprovalTable(t *testing.T) {
	t.Parallel()
	sc := Scope{RequireApproval: &ApprovalRules{
		Tools:    []string{" Nuclei "},
		HighRisk: true,
		Targets:  &Targets{Hostnames: []string{"prod.example.com"}, URLGlobs: []string{"https://example.com/billing/*"}},
	}}
	cases := []struct {
		name string
		req  Request
		want bool
		sub  string
	}{
		{"listed tool", Request{Tool: "nuclei"}, true, "nuclei requires operator approval"},
		{"high risk tool", Request{Tool: "sqlmap"}, true, "classified high risk"},
		{"approval target host", Request{Tool: "curl", Argv: []string{"prod.example.com"}}, true, "requires operator approval before it may be tested"},
		{"approval target url", Request{Tool: "curl", Argv: []string{"https://example.com/billing/x"}}, true, "requires operator approval before it may be tested"},
		{"ordinary", Request{Tool: "curl", Argv: []string{"www.example.com"}}, false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d := sc.NeedsApproval(tc.req)
			if d.RequiresApproval != tc.want || (tc.want && (d.Rule != RuleRequiresApproval || !strings.Contains(d.Reason, tc.sub))) {
				t.Fatalf("decision = %+v", d)
			}
		})
	}
	if d := (Scope{}).NeedsApproval(Request{Tool: "sqlmap"}); d.RequiresApproval || !d.Allowed {
		t.Fatalf("no rules: %+v", d)
	}
	if d := (Scope{RequireApproval: &ApprovalRules{}}).NeedsApproval(Request{Tool: "sqlmap"}); d.RequiresApproval {
		t.Fatalf("empty rules: %+v", d)
	}
	// An approval rule on the intersected sandbox scope is honoured too.
	eff := Scope{}.intersect(Scope{Hostnames: []string{"example.com"}, RequireApproval: &ApprovalRules{Tools: []string{"hydra"}}})
	if d := eff.NeedsApproval(Request{Tool: "hydra"}); !d.RequiresApproval {
		t.Fatalf("chained approval: %+v", d)
	}
	if d := eff.NeedsApproval(Request{Tool: "nmap"}); d.RequiresApproval {
		t.Fatalf("chained approval for another tool: %+v", d)
	}
}

func TestApprovalDenyTargetsMalformedStillRequiresApproval(t *testing.T) {
	t.Parallel()
	sc := Scope{RequireApproval: &ApprovalRules{Targets: &Targets{CIDRs: []string{"bogus"}}}}
	d := sc.NeedsApproval(Request{Tool: "curl", Argv: []string{"192.0.2.1"}})
	if !d.RequiresApproval || !strings.Contains(d.Reason, "malformed") {
		t.Fatalf("decision = %+v", d)
	}
}

func TestRateLimiterZeroValues(t *testing.T) {
	t.Parallel()
	rl := NewRateLimiter()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if d := rl.Allow(0, "nmap", &RateLimits{PerMinute: 1}, now); !d.Allowed {
		t.Fatal("engagement 0 must not be limited")
	}
	if d := rl.Allow(1, "nmap", &RateLimits{PerMinute: 1}, time.Time{}); !d.Allowed {
		t.Fatalf("first call: %+v", d)
	}
	if d := rl.Allow(1, "nmap", &RateLimits{PerMinute: 1}, time.Time{}); d.Allowed || d.Rule != RuleRateLimit {
		t.Fatalf("second call: %+v", d)
	}
}

func TestBindingRegistryPeekAndAttribution(t *testing.T) {
	t.Parallel()
	r := NewBindingRegistry()
	if id, tid, tg := r.Peek(""); id != 0 || tid != "" || tg != "" {
		t.Fatalf("empty id Peek = %d %q %q", id, tid, tg)
	}
	if id, _, _ := r.Peek("missing"); id != 0 {
		t.Fatalf("missing Peek = %d", id)
	}
	r.For("c1").Bind(7, "t-1", "example.com", Scope{})
	if id, tid, tg := r.Peek("c1"); id != 7 || tid != "t-1" || tg != "example.com" {
		t.Fatalf("Peek = %d %q %q", id, tid, tg)
	}
	if id, tid, tg := AttributionFromContext(context.Background()); id != 0 || tid != "" || tg != "" {
		t.Fatalf("no binder: %d %q %q", id, tid, tg)
	}
}

func TestSSHCommands(t *testing.T) {
	t.Parallel()
	base := Config{
		Transport: TransportSSH, SSHHost: "host.example.com", SSHUser: "ops",
		SSHKnownHosts: "known_hosts", SSHIdentityFile: "id_key",
	}
	cmd := Command(context.Background(), base, "nmap", "-p", "80", "it's here", "")
	want := []string{"ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile=known_hosts", "-o", "IdentitiesOnly=yes", "-i", "id_key",
		"-p", "22", "ops@host.example.com", "--", "nmap", "-p", "80", `'it'\''s here'`, "''"}
	if !reflect.DeepEqual(cmd.Args, want) {
		t.Fatalf("Args = %q\nwant   %q", cmd.Args, want)
	}

	accept := base
	accept.SSHBin, accept.SSHPort, accept.SSHStrictHostKeyChecking = "myssh", 2200, " Accept-New "
	cmd = ShellCommand(context.Background(), accept, "sh", "ls -l", "/work dir")
	if cmd.Args[0] != "myssh" || !contains(cmd.Args, "StrictHostKeyChecking=accept-new") || !contains(cmd.Args, "2200") {
		t.Fatalf("Args = %q", cmd.Args)
	}
	if tail := cmd.Args[len(cmd.Args)-3:]; !reflect.DeepEqual(tail, []string{"sh", "-c", `'cd '\''/work dir'\'' && ls -l'`}) {
		t.Fatalf("tail = %q", tail)
	}
	if got := sshShellTokens("sh", "id", ""); got[2] != "id" {
		t.Fatalf("no workdir: %q", got)
	}
	if got := shellQuote("ok_-./:@%+=,"); got != "ok_-./:@%+=," {
		t.Fatalf("safe token quoted: %q", got)
	}
	if got := shellQuote(""); got != "''" {
		t.Fatalf("empty = %q", got)
	}
	if got := shellQuote("a;b"); got != "'a;b'" {
		t.Fatalf("metachar = %q", got)
	}
}

func TestSSHAndUnknownTransportsFailClosed(t *testing.T) {
	t.Parallel()
	incomplete := Config{Transport: TransportSSH, SSHHost: "host.example.com"}
	for name, cmd := range map[string]cmdErr{
		"command": {Command(context.Background(), incomplete, "id")},
		"shell":   {ShellCommand(context.Background(), incomplete, "sh", "id", "")},
	} {
		err := cmd.get()
		if !errors.Is(err, ErrSSHConfigIncomplete) {
			t.Fatalf("%s: err = %v", name, err)
		}
		for _, f := range []string{"ssh_user", "ssh_known_hosts", "ssh_identity_file"} {
			if !strings.Contains(err.Error(), f) {
				t.Errorf("%s: %q missing %s", name, err, f)
			}
		}
		if strings.Contains(err.Error(), "ssh_host,") {
			t.Errorf("%s: ssh_host reported missing", name)
		}
	}
	odd := Config{Transport: Transport("carrier-pigeon")}
	for name, c := range map[string]cmdErr{
		"command": {Command(context.Background(), odd, "id")},
		"shell":   {ShellCommand(context.Background(), odd, "sh", "id", "")},
	} {
		if err := c.get(); !errors.Is(err, ErrTransportNotImplemented) {
			t.Fatalf("%s: err = %v", name, err)
		}
	}
}

type cmdErr struct{ *exec.Cmd }

func (c cmdErr) get() error { return c.Err }

func contains(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}
