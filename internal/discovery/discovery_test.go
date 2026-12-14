package discovery

import (
	"context"
	"errors"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"

	"tester-harness/internal/events"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"
)

// recordingBus is an events.Bus that keeps every published event.
type recordingBus struct {
	mu  sync.Mutex
	evs []events.ActivityEvent
}

func (b *recordingBus) Publish(ev events.ActivityEvent) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.evs = append(b.evs, ev)
}

func (b *recordingBus) Subscribe(events.Filter) (<-chan events.ActivityEvent, func()) {
	ch := make(chan events.ActivityEvent)
	close(ch)
	return ch, func() {}
}

func (b *recordingBus) Recent(events.Filter) []events.ActivityEvent { return b.events("") }

// events returns the recorded events, optionally filtered by type.
func (b *recordingBus) events(typ string) []events.ActivityEvent {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []events.ActivityEvent
	for _, ev := range b.evs {
		if typ == "" || ev.Type == typ {
			out = append(out, ev)
		}
	}
	return out
}

func textResult(text string) *toolapi.ToolResult {
	return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: text}}}
}

func TestNewAndProfiles(t *testing.T) {
	s := New(nil, nil, nil, nil, nil)
	if s.logger == nil {
		t.Fatal("nil logger not defaulted")
	}
	got := s.Profiles()
	sort.Strings(got)
	if want := []string{"full", "quick", "web"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("profiles = %v, want %v", got, want)
	}
}

func TestDefaultProfileSteps(t *testing.T) {
	type call struct {
		tool string
		kind targetKind
		args map[string]interface{}
	}
	const tgt = "192.0.2.1"
	ping := call{"nmap-advanced", kindHost, map[string]interface{}{"target": tgt, "scan_type": "-sn"}}
	ports := func(p string) call {
		return call{"nmap", kindHost, map[string]interface{}{"target": tgt, "ports": p}}
	}
	want := map[string][]call{
		"quick": {ping, ports("1-1000")},
		"full": {
			ping,
			ports("1-1024,1433,3306,3389,5432,5900,6379,8080,8443,27017"),
			{"dns_lookup", kindHostname, map[string]interface{}{"domain": tgt}},
			{"whois", kindHostname, map[string]interface{}{"target": tgt}},
		},
		"web": {
			ports("80,443,8080,8443,8000,8888"),
			{"katana", kindWeb, map[string]interface{}{"url": tgt, "depth": 2}},
		},
	}
	profiles := defaultProfiles()
	if len(profiles) != len(want) {
		t.Fatalf("got %d profiles, want %d", len(profiles), len(want))
	}
	for name, steps := range want {
		got := profiles[name]
		if len(got) != len(steps) {
			t.Fatalf("%s: %d steps, want %d", name, len(got), len(steps))
		}
		for i, w := range steps {
			g := call{got[i].tool, got[i].kind, got[i].argsFor(tgt)}
			if !reflect.DeepEqual(g, w) {
				t.Errorf("%s step %d = %+v, want %+v", name, i, g, w)
			}
		}
	}
}

func TestSweepConfigErrors(t *testing.T) {
	srv := mcp.NewServer(zap.NewNop())
	cases := []struct {
		name    string
		s       *Sweeper
		profile string
		want    []string
	}{
		{"no server", New(nil, nil, nil, nil, nil), "quick", []string{"mcp server not configured"}},
		{"unknown profile", New(srv, nil, nil, nil, nil), "stealth", []string{`unknown profile "stealth"`, "full", "quick", "web"}},
		{"no engagements", New(srv, nil, nil, nil, nil), "quick", []string{"engagements store not configured"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := tc.s.Sweep(context.Background(), 7, tc.profile)
			if err == nil {
				t.Fatal("expected error")
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q missing %q", err, w)
				}
			}
			if res.EngagementID != 7 || res.Profile != tc.profile || res.StartedAt.IsZero() {
				t.Errorf("result header not populated: %+v", res)
			}
		})
	}
}

func TestTargetsForKind(t *testing.T) {
	full := parsedScope{
		CIDRs:     []string{"192.0.2.0/24"},
		Hostnames: []string{"example.com"},
		URLGlobs:  []string{"https://app.example.com/*"},
	}
	cases := []struct {
		name string
		sc   parsedScope
		kind targetKind
		want []string
	}{
		{"host", full, kindHost, []string{"192.0.2.0/24", "example.com"}},
		{"hostname", full, kindHostname, []string{"example.com"}},
		{"web", full, kindWeb, []string{"https://app.example.com/", "http://example.com"}},
		{"host empty", parsedScope{}, kindHost, []string{}},
		{"hostname empty", parsedScope{}, kindHostname, []string{}},
		{"host:port, suffix and wildcard entries", parsedScope{
			Hostnames: []string{"app.example.com:8443", ".example.com", "*.example.com", "app.example.com"},
			URLGlobs:  []string{"*", "https://*.example.com/*", "https://app.example.com/*", "https://app.example.com/*"},
		}, kindWeb, []string{"https://app.example.com/", "http://app.example.com:8443", "http://app.example.com"}},
		{"host:port entry scans the host once", parsedScope{Hostnames: []string{"app.example.com:8443", "app.example.com"}}, kindHost, []string{"app.example.com"}},
		{"pattern entries are not looked up", parsedScope{Hostnames: []string{".example.com", "*.example.com", "[::1]:22"}}, kindHostname, []string{"::1"}},
		{"web empty", parsedScope{}, kindWeb, []string{}},
	}
	s := New(nil, nil, nil, nil, nil)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := s.targetsForKind(tc.sc, tc.kind); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %#v, want %#v", got, tc.want)
			}
		})
	}
}

func TestInScope(t *testing.T) {
	gate := sandbox.Scope{
		CIDRs:     []string{"192.0.2.0/24", "2001:DB8::/32"},
		Hostnames: []string{"example.com"},
		URLGlobs:  []string{"https://app.example.com/*"},
	}
	// Surrounding whitespace in an entry is ignored everywhere.
	padded := sandbox.Scope{CIDRs: []string{" 192.0.2.0/24 "}, Hostnames: []string{"example.com"}}
	cases := []struct {
		name   string
		gate   sandbox.Scope
		target string
		want   bool
	}{
		{"listed cidr", gate, "192.0.2.0/24", true},
		{"listed cidr case-insensitive", gate, "2001:db8::/32", true},
		{"subnet of listed cidr", gate, "192.0.2.128/25", true},
		{"supernet of listed cidr", gate, "192.0.0.0/16", false},
		{"overlapping cidr", gate, "192.0.2.128/24", true},
		{"ipv6 subnet", gate, "2001:db8:1::/48", true},
		{"unlisted cidr", gate, "198.51.100.0/24", false},
		{"ip inside cidr", gate, "192.0.2.10", true},
		{"ip outside cidr", gate, "203.0.113.5", false},
		{"listed hostname", gate, "example.com", true},
		{"unlisted hostname", gate, "example.org", false},
		{"url glob", gate, "https://app.example.com/login", true},
		{"url by hostname", gate, "http://example.com", true},
		{"unlisted url", gate, "https://example.net/", false},
		{"padded cidr", padded, "192.0.2.0/24", true},
		{"hostname beside padded cidr", padded, "example.com", true},
		{"host:port entry", sandbox.Scope{Hostnames: []string{"example.com:8443"}}, "example.com:8443", true},
		{"host:port entry names the host", sandbox.Scope{Hostnames: []string{"example.com:8443"}}, "example.com", true},
		{"malformed cidr fails closed", sandbox.Scope{CIDRs: []string{"not-a-cidr"}, Hostnames: []string{"example.com"}}, "example.com", false},
		{"empty allow-list", sandbox.Scope{}, "203.0.113.5", true},
	}
	s := New(nil, nil, nil, nil, nil)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := s.inScope(tc.gate, tc.target, kindHost); got != tc.want {
				t.Fatalf("inScope(%q) = %v, want %v", tc.target, got, tc.want)
			}
		})
	}
}

func TestParseHosts(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want []parsedHost
	}{
		{
			name: "nmap report",
			raw: strings.Join([]string{
				"Starting Nmap 7.94 ( https://nmap.org )",
				"Nmap scan report for example.com (192.0.2.10)",
				"Host is up (0.010s latency).",
				"PORT     STATE         SERVICE  VERSION",
				"22/tcp   open          ssh      OpenSSH 9.6 (protocol 2.0)",
				"80/tcp   open          http",
				"443/tcp  closed        https",
				"161/udp  open|filtered snmp",
				"53/UDP   open          domain",
				"Nmap scan report for 192.0.2.11",
				"8080/tcp open http-proxy",
				"Nmap scan report for host.example.com",
				"Nmap done: 3 IP addresses (3 hosts up) scanned in 1.00 seconds",
			}, "\n"),
			want: []parsedHost{
				{address: "192.0.2.10", hostname: "example.com", services: []parsedService{
					{port: 22, proto: "tcp", service: "ssh", version: "OpenSSH 9.6 (protocol 2.0)"},
					{port: 80, proto: "tcp", service: "http"},
					{port: 53, proto: "udp", service: "domain"},
				}},
				{address: "192.0.2.11", services: []parsedService{{port: 8080, proto: "tcp", service: "http-proxy"}}},
				{hostname: "host.example.com"},
			},
		},
		{
			name: "crlf line endings",
			raw:  "Nmap scan report for example.com (192.0.2.12)\r\n25/tcp open smtp Postfix\r\n",
			want: []parsedHost{{address: "192.0.2.12", hostname: "example.com", services: []parsedService{
				{port: 25, proto: "tcp", service: "smtp", version: "Postfix"},
			}}},
		},
		{
			name: "ip repeated in parens",
			raw:  "Nmap scan report for 192.0.2.5 (192.0.2.5)",
			want: []parsedHost{{address: "192.0.2.5"}},
		},
		{
			name: "ipv6 in parens",
			raw:  "Nmap scan report for example.com (2001:db8::1)",
			want: []parsedHost{{address: "2001:db8::1", hostname: "example.com"}},
		},
		{
			name: "ports before any report are ignored",
			raw:  "80/tcp open http\nNmap scan report for 192.0.2.6",
			want: []parsedHost{{address: "192.0.2.6"}},
		},
		{
			name: "out-of-range ports dropped",
			raw:  "Nmap scan report for 192.0.2.7\n0/tcp open zero\n70000/tcp open big\n65535/tcp open top",
			want: []parsedHost{{address: "192.0.2.7", services: []parsedService{{port: 65535, proto: "tcp", service: "top"}}}},
		},
		{name: "not nmap output", raw: "example.com has address 192.0.2.10", want: nil},
		{name: "empty", raw: "", want: nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseHosts(tc.raw); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %+v\nwant %+v", got, tc.want)
			}
		})
	}
}

func TestBareTarget(t *testing.T) {
	cases := []struct {
		in, addr, host string
	}{
		{"", "", ""},
		{"   ", "", ""},
		{"192.0.2.0/24", "", ""},
		{"192.0.2.1", "192.0.2.1", ""},
		{"2001:db8::1", "2001:db8::1", ""},
		{" example.com ", "", "example.com"},
		{"example.com:8080", "", "example.com"},
		{"http://example.com/path?q=1", "", "example.com"},
		{"https://example.com:8443#frag", "", "example.com"},
		{"http://192.0.2.9:8080/", "192.0.2.9", ""},
		{"http://[2001:db8::1]:8443/", "2001:db8::1", ""},
		{"*.example.com", "", ""},
		{"https://*.example.com/", "", ""},
		{"http:///path", "", ""},
	}
	for _, tc := range cases {
		addr, host := bareTarget(tc.in)
		if addr != tc.addr || host != tc.host {
			t.Errorf("bareTarget(%q) = (%q, %q), want (%q, %q)", tc.in, addr, host, tc.addr, tc.host)
		}
	}
}

func TestURLFromGlob(t *testing.T) {
	cases := []struct{ in, want string }{
		{"https://app.example.com/*", "https://app.example.com/"},
		{"example.com/*", "http://example.com/"},
		{"  example.com/app**  ", "http://example.com/app"},
		{"http://example.com", "http://example.com"},
		{"*", ""},
		{"https://*.example.com/*", ""},
		{"https://app.example.com/a?b*", ""},
		{"", ""},
	}
	for _, tc := range cases {
		if got := urlFromGlob(tc.in); got != tc.want {
			t.Errorf("urlFromGlob(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestPublishSweep(t *testing.T) {
	New(nil, nil, nil, nil, nil).publishSweep(SweepResult{StepsRun: 1, StepErrors: 1})

	cases := []struct {
		name          string
		run, errs     int
		wantStatus    string
		hosts, svcs   int
		scanned, skip int
	}{
		{"all steps failed", 2, 2, events.StatusFailed, 0, 0, 1, 0},
		{"some steps failed", 3, 1, events.StatusCompleted, 2, 4, 1, 1},
		{"nothing ran", 0, 0, events.StatusCompleted, 0, 0, 0, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bus := &recordingBus{}
			s := New(nil, nil, nil, bus, nil)
			res := SweepResult{
				EngagementID: 42, Profile: "quick",
				HostsFound: tc.hosts, ServicesFound: tc.svcs,
				TargetsScanned: tc.scanned, TargetsSkipped: tc.skip,
				StepsRun: tc.run, StepErrors: tc.errs,
			}
			res.FinishedAt = res.StartedAt.Add(1500 * time.Millisecond)
			s.publishSweep(res)
			evs := bus.Recent(events.Filter{})
			if len(evs) != 1 {
				t.Fatalf("got %d events, want 1", len(evs))
			}
			ev := evs[0]
			if ev.Type != events.TypeDiscoverySweep || ev.Source != events.SourceSystem || ev.ToolName != "discovery" ||
				ev.EngagementID != 42 || ev.Status != tc.wantStatus || ev.DurationMS != 1500 {
				t.Fatalf("unexpected event header: %+v", ev)
			}
			want := map[string]any{
				"profile": "quick", "hosts_found": tc.hosts, "services_found": tc.svcs,
				"targets_scanned": tc.scanned, "targets_skipped": tc.skip,
				"steps_run": tc.run, "step_errors": tc.errs,
			}
			if !reflect.DeepEqual(ev.Payload, want) {
				t.Fatalf("payload = %v, want %v", ev.Payload, want)
			}
		})
	}
}

func TestPublishHost(t *testing.T) {
	New(nil, nil, nil, nil, nil).publishHost(1, "192.0.2.1", "", "nmap")

	bus := &recordingBus{}
	New(nil, nil, nil, bus, nil).publishHost(9, "192.0.2.1", "example.com", "nmap")
	evs := bus.events(events.TypeDiscoveryHost)
	if len(evs) != 1 {
		t.Fatalf("got %d host events, want 1", len(evs))
	}
	ev := evs[0]
	if ev.Status != events.StatusCompleted || ev.Source != events.SourceSystem || ev.ToolName != "discovery" || ev.EngagementID != 9 {
		t.Fatalf("unexpected event header: %+v", ev)
	}
	want := map[string]any{"address": "192.0.2.1", "hostname": "example.com", "via": "nmap"}
	if !reflect.DeepEqual(ev.Payload, want) {
		t.Fatalf("payload = %v, want %v", ev.Payload, want)
	}
}

func TestTextHelpers(t *testing.T) {
	if got := resultText(nil); got != "" {
		t.Errorf("resultText(nil) = %q", got)
	}
	r := &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: "a\n"}, {Type: "text", Text: "b"}}}
	if got := resultText(r); got != "a\nb" {
		t.Errorf("resultText = %q, want %q", got, "a\nb")
	}
	if got := excerpt("  abc  ", 10); got != "abc" {
		t.Errorf("excerpt short = %q", got)
	}
	if got := excerpt("abcdef", 3); got != "abc…" {
		t.Errorf("excerpt long = %q", got)
	}
	if got := excerpt("aé", 2); got != "a…" {
		t.Errorf("excerpt split a character: %q", got)
	}
	if got := firstLine("  one\ntwo "); got != "one" {
		t.Errorf("firstLine multi = %q", got)
	}
	if got := firstLine(" solo "); got != "solo" {
		t.Errorf("firstLine single = %q", got)
	}
}

func TestRunStep(t *testing.T) {
	var (
		mu       sync.Mutex
		lastArgs map[string]any
	)
	srv := mcp.NewServer(zap.NewNop())
	srv.RegisterTool(toolapi.Tool{Name: "ok"}, func(_ context.Context, args map[string]any) (*toolapi.ToolResult, error) {
		mu.Lock()
		lastArgs = args
		mu.Unlock()
		return textResult(strings.Repeat("x", 700)), nil
	})
	srv.RegisterTool(toolapi.Tool{Name: "fails"}, func(context.Context, map[string]any) (*toolapi.ToolResult, error) {
		return nil, errors.New("exec: binary missing")
	})
	srv.RegisterTool(toolapi.Tool{Name: "iserror"}, func(context.Context, map[string]any) (*toolapi.ToolResult, error) {
		r := textResult("  scan aborted\nstderr detail  ")
		r.IsError = true
		return r, nil
	})

	srv.RegisterTool(toolapi.Tool{Name: "silent-error"}, func(context.Context, map[string]any) (*toolapi.ToolResult, error) {
		return &toolapi.ToolResult{IsError: true}, nil
	})

	s := New(srv, nil, nil, nil, nil)
	stepFor := func(tool string) step {
		return step{tool: tool, kind: kindHost, argsFor: func(t string) map[string]interface{} {
			return map[string]interface{}{"target": t}
		}}
	}
	ctx := context.Background()

	sn := s.runStep(ctx, 1, stepFor("ok"), "192.0.2.1", map[string]bool{})
	if sn.Tool != "ok" || sn.Error != "" || sn.Hosts != 0 || sn.Services != 0 {
		t.Errorf("ok step = %+v", sn)
	}
	if want := strings.Repeat("x", 600) + "…"; sn.RawExcerpt != want {
		t.Errorf("ok excerpt has %d bytes, want %d", len(sn.RawExcerpt), len(want))
	}
	mu.Lock()
	if !reflect.DeepEqual(lastArgs, map[string]any{"target": "192.0.2.1"}) {
		t.Errorf("tool args = %v", lastArgs)
	}
	mu.Unlock()

	sn = s.runStep(ctx, 1, stepFor("fails"), "192.0.2.1", map[string]bool{})
	if sn.Error != "exec: binary missing" || sn.RawExcerpt != "" {
		t.Errorf("failing step = %+v", sn)
	}

	sn = s.runStep(ctx, 1, stepFor("iserror"), "192.0.2.1", map[string]bool{})
	if sn.Error != "scan aborted" || sn.RawExcerpt != "scan aborted\nstderr detail" {
		t.Errorf("error-result step = %+v", sn)
	}

	sn = s.runStep(ctx, 1, stepFor("silent-error"), "192.0.2.1", map[string]bool{})
	if sn.Error == "" {
		t.Errorf("an error result with no text must still count as a failed step: %+v", sn)
	}

	sn = s.runStep(ctx, 1, stepFor("missing"), "192.0.2.1", map[string]bool{})
	if !strings.Contains(sn.Error, "not found") {
		t.Errorf("unregistered tool step = %+v", sn)
	}
}

func TestIngestWithoutStore(t *testing.T) {
	got := New(nil, nil, nil, nil, nil).ingest(context.Background(), 1, "nmap", "192.0.2.1",
		"Nmap scan report for 192.0.2.1\n22/tcp open ssh", map[string]bool{})
	if len(got.hosts) != 0 || len(got.services) != 0 {
		t.Fatalf("ingest without store = %+v, want nothing", got)
	}
}
