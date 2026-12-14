package discovery

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/mcp"
	"tester-harness/internal/testkit/pgtest"
	"tester-harness/internal/toolapi"
)

type pgFixture struct {
	engagements *pgdb.Engagements
	hosts       *pgdb.DiscoveredHosts
}

func newPGFixture(t *testing.T) pgFixture {
	t.Helper()
	pool, err := pgdb.New(context.Background(), pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	engagements := pgdb.NewEngagements(pool)
	engagements.SetTargets(pgdb.NewTargets(pool))
	return pgFixture{engagements: engagements, hosts: pgdb.NewDiscoveredHosts(pool)}
}

func (f pgFixture) start(t *testing.T, name, scope string) pgdb.Engagement {
	t.Helper()
	var raw []byte
	if scope != "" {
		raw = []byte(scope)
	}
	eng, err := f.engagements.Start(context.Background(), pgdb.Engagement{Name: name, Target: "example.com", Scope: raw})
	if err != nil {
		t.Fatal(err)
	}
	return eng
}

// storedHosts maps address -> "hostname|source|port/proto/service=version,...".
func (f pgFixture) storedHosts(t *testing.T, engagementID int64) map[string]string {
	t.Helper()
	list, err := f.hosts.ListByEngagement(context.Background(), engagementID)
	if err != nil {
		t.Fatal(err)
	}
	out := make(map[string]string, len(list))
	for _, h := range list {
		svcs := make([]string, 0, len(h.Services))
		for _, s := range h.Services {
			svcs = append(svcs, fmt.Sprintf("%d/%s/%s=%s", s.Port, s.Proto, s.Service, s.Version))
		}
		out[h.Address] = h.Hostname + "|" + h.Source + "|" + strings.Join(svcs, ",")
	}
	return out
}

type toolCall struct{ tool, target string }

// fakeTools registers canned tool handlers on a real MCP server and records
// each call.
type fakeTools struct {
	srv   *mcp.Server
	mu    sync.Mutex
	calls []toolCall
}

func newFakeTools() *fakeTools { return &fakeTools{srv: mcp.NewServer(zap.NewNop())} }

// add registers tool: it reads the target from argKey and answers out[target],
// or fails with err when non-nil.
func (f *fakeTools) add(tool, argKey string, out map[string]string, err error) {
	f.srv.RegisterTool(toolapi.Tool{Name: tool}, func(_ context.Context, args map[string]any) (*toolapi.ToolResult, error) {
		target, _ := args[argKey].(string)
		f.mu.Lock()
		f.calls = append(f.calls, toolCall{tool, target})
		f.mu.Unlock()
		if err != nil {
			return nil, err
		}
		return textResult(out[target]), nil
	})
}

// addByTransport registers tool like add, but answers out[target+" "+t],
// where t is the transport flag the call set (plaintext or insecure), or
// out[target] when it set neither.
func (f *fakeTools) addByTransport(tool string, out map[string]string) {
	f.srv.RegisterTool(toolapi.Tool{Name: tool}, func(_ context.Context, args map[string]any) (*toolapi.ToolResult, error) {
		key, _ := args["target"].(string)
		f.mu.Lock()
		f.calls = append(f.calls, toolCall{tool, key})
		f.mu.Unlock()
		for _, t := range []string{"plaintext", "insecure"} {
			if on, _ := args[t].(bool); on {
				key += " " + t
			}
		}
		return textResult(out[key]), nil
	})
}

func (f *fakeTools) recorded() []toolCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]toolCall(nil), f.calls...)
}

type targetSummary struct {
	target          string
	inScope         bool
	hosts, services int
	steps           []string // tool:hosts:services[:error]
}

func summarize(notes []TargetNote) []targetSummary {
	out := make([]targetSummary, 0, len(notes))
	for _, n := range notes {
		ts := targetSummary{target: n.Target, inScope: n.InScope, hosts: n.Hosts, services: n.Services}
		for _, s := range n.Steps {
			st := fmt.Sprintf("%s:%d:%d", s.Tool, s.Hosts, s.Services)
			if s.Error != "" {
				st += ":" + s.Error
			}
			ts.steps = append(ts.steps, st)
		}
		out = append(out, ts)
	}
	return out
}

func TestSweepFullProfileIngestsHostsAndServices(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newPGFixture(t)
	// The blank hostname is trimmed and skipped.
	eng := f.start(t, "sweep-full", `{"cidrs":["192.0.2.0/29"],"hostnames":["example.com","  "]}`)

	tools := newFakeTools()
	tools.add("nmap-advanced", "target", map[string]string{
		"192.0.2.0/29": "Nmap scan report for 192.0.2.1\nHost is up.\nNmap scan report for gw.example.com (192.0.2.2)\nHost is up.\n",
		"example.com":  "Nmap scan report for example.com (192.0.2.10)\nHost is up.\n",
	}, nil)
	tools.add("nmap", "target", map[string]string{
		"192.0.2.0/29": "Nmap scan report for 192.0.2.1\nPORT STATE SERVICE VERSION\n22/tcp open ssh OpenSSH 9.6\n80/tcp open http\n",
		"example.com":  "Nmap scan report for example.com (192.0.2.10)\n443/tcp open https nginx 1.25\n",
	}, nil)
	tools.add("dns_lookup", "domain", map[string]string{"example.com": "example.com has address 192.0.2.10"}, nil)
	tools.add("whois", "target", nil, errors.New("whois: connection refused"))

	bus := &recordingBus{}
	res, err := New(tools.srv, f.hosts, f.engagements, bus, nil).Sweep(ctx, eng.ID, "full")
	if err != nil {
		t.Fatal(err)
	}

	wantCalls := []toolCall{
		{"nmap-advanced", "192.0.2.0/29"}, {"nmap-advanced", "example.com"},
		{"nmap", "192.0.2.0/29"}, {"nmap", "example.com"},
		{"dns_lookup", "example.com"}, {"whois", "example.com"},
	}
	if got := tools.recorded(); !reflect.DeepEqual(got, wantCalls) {
		t.Fatalf("tool calls = %v, want %v", got, wantCalls)
	}

	if res.EngagementID != eng.ID || res.Profile != "full" || res.FinishedAt.Before(res.StartedAt) {
		t.Errorf("result header = %+v", res)
	}
	// Hosts are counted once each: 192.0.2.1, gw (192.0.2.2) and example.com (192.0.2.10).
	if res.StepsRun != 6 || res.StepErrors != 1 || res.HostsFound != 3 || res.ServicesFound != 3 ||
		res.TargetsScanned != 2 || res.TargetsSkipped != 0 {
		t.Errorf("counters: steps %d errors %d hosts %d services %d scanned %d skipped %d",
			res.StepsRun, res.StepErrors, res.HostsFound, res.ServicesFound, res.TargetsScanned, res.TargetsSkipped)
	}
	wantNotes := []targetSummary{
		{"192.0.2.0/29", true, 2, 2, []string{"nmap-advanced:2:0", "nmap:1:2"}},
		// dns_lookup adds nothing: example.com is already recorded under 192.0.2.10.
		{"example.com", true, 1, 1, []string{"nmap-advanced:1:0", "nmap:1:1", "dns_lookup:0:0", "whois:0:0:whois: connection refused"}},
	}
	if got := summarize(res.Targets); !reflect.DeepEqual(got, wantNotes) {
		t.Errorf("targets = %+v\nwant %+v", got, wantNotes)
	}
	if ex := res.Targets[0].Steps[1].RawExcerpt; !strings.HasPrefix(ex, "Nmap scan report for 192.0.2.1") {
		t.Errorf("raw excerpt = %q", ex)
	}

	wantStored := map[string]string{
		"192.0.2.1":  "|discovery:nmap|22/tcp/ssh=OpenSSH 9.6,80/tcp/http=",
		"192.0.2.2":  "gw.example.com|discovery:nmap-advanced|",
		"192.0.2.10": "example.com|discovery:nmap|443/tcp/https=nginx 1.25",
	}
	if got := f.storedHosts(t, eng.ID); !reflect.DeepEqual(got, wantStored) {
		t.Errorf("stored hosts = %v\nwant %v", got, wantStored)
	}

	if n := len(bus.events(events.TypeDiscoveryHost)); n != 5 {
		t.Errorf("host events = %d, want 5", n)
	}
	sweeps := bus.events(events.TypeDiscoverySweep)
	if len(sweeps) != 1 || sweeps[0].Status != events.StatusCompleted || sweeps[0].EngagementID != eng.ID ||
		sweeps[0].Payload["hosts_found"] != 3 || sweeps[0].Payload["step_errors"] != 1 {
		t.Errorf("sweep events = %+v", sweeps)
	}
}

// A scope holding an entry that is not a valid range sweeps nothing: the gate
// fails closed on it, so every target is noted out of scope and no tool runs.
func TestSweepFailsClosedOnAMalformedScope(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newPGFixture(t)
	eng := f.start(t, "sweep-malformed", `{"cidrs":["192.0.2.0/33"],"hostnames":["example.com"]}`)

	tools := newFakeTools()
	for _, tool := range []string{"nmap-advanced", "nmap", "whois"} {
		tools.add(tool, "target", nil, nil)
	}
	tools.add("dns_lookup", "domain", nil, nil)

	res, err := New(tools.srv, f.hosts, f.engagements, nil, zap.NewNop()).Sweep(ctx, eng.ID, "full")
	if err != nil {
		t.Fatal(err)
	}
	if calls := tools.recorded(); len(calls) != 0 {
		t.Errorf("tools ran under a malformed scope: %v", calls)
	}
	if res.StepsRun != 0 || res.TargetsScanned != 0 || res.TargetsSkipped != 2 {
		t.Errorf("counters: steps %d scanned %d skipped %d", res.StepsRun, res.TargetsScanned, res.TargetsSkipped)
	}
	want := []targetSummary{{target: "192.0.2.0/33"}, {target: "example.com"}}
	if got := summarize(res.Targets); !reflect.DeepEqual(got, want) {
		t.Errorf("targets = %+v, want %+v", got, want)
	}
}

func TestSweepWebProfile(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newPGFixture(t)
	// A host:port hostname entry names its host: it is port-scanned as the host
	// and crawled on its port. A wildcard glob names no URL to crawl.
	eng := f.start(t, "sweep-web",
		`{"hostnames":["example.com:8443"],"url_globs":["https://app.example.com/*","http://198.51.100.7/*","https://*.example.com/*"]}`)

	tools := newFakeTools()
	tools.add("nmap", "target", nil, nil)
	tools.add("katana", "url", map[string]string{
		"https://app.example.com/": "https://app.example.com/login\nhttps://app.example.com/static/app.js\n",
		"http://198.51.100.7/":     "http://198.51.100.7/index.html\n",
	}, nil)

	res, err := New(tools.srv, f.hosts, f.engagements, nil, zap.NewNop()).Sweep(ctx, eng.ID, "web")
	if err != nil {
		t.Fatal(err)
	}

	wantCalls := []toolCall{
		{"nmap", "example.com"},
		{"katana", "https://app.example.com/"}, {"katana", "http://198.51.100.7/"}, {"katana", "http://example.com:8443"},
	}
	if got := tools.recorded(); !reflect.DeepEqual(got, wantCalls) {
		t.Fatalf("tool calls = %v, want %v", got, wantCalls)
	}
	if res.StepsRun != 4 || res.StepErrors != 0 || res.TargetsScanned != 4 || res.TargetsSkipped != 0 || res.HostsFound != 3 {
		t.Errorf("counters: steps %d errors %d scanned %d skipped %d hosts %d",
			res.StepsRun, res.StepErrors, res.TargetsScanned, res.TargetsSkipped, res.HostsFound)
	}
	// Output that names no host records the step's target; the crawl of
	// example.com:8443 adds nothing, as the port scan already recorded it.
	wantNotes := []targetSummary{
		{"example.com", true, 1, 0, []string{"nmap:1:0"}},
		{"https://app.example.com/", true, 1, 0, []string{"katana:1:0"}},
		{"http://198.51.100.7/", true, 1, 0, []string{"katana:1:0"}},
		{"http://example.com:8443", true, 0, 0, []string{"katana:0:0"}},
	}
	if got := summarize(res.Targets); !reflect.DeepEqual(got, wantNotes) {
		t.Errorf("targets = %+v\nwant %+v", got, wantNotes)
	}
	want := map[string]string{
		"example.com":     "example.com|discovery:nmap|",
		"app.example.com": "app.example.com|discovery:katana|",
		"198.51.100.7":    "|discovery:katana|",
	}
	if got := f.storedHosts(t, eng.ID); !reflect.DeepEqual(got, want) {
		t.Errorf("stored hosts = %v, want %v", got, want)
	}
	// A second sweep starts from what the first recorded: nothing new is stored.
	if _, err := New(tools.srv, f.hosts, f.engagements, nil, zap.NewNop()).Sweep(ctx, eng.ID, "web"); err != nil {
		t.Fatal(err)
	}
	if got := f.storedHosts(t, eng.ID); !reflect.DeepEqual(got, want) {
		t.Errorf("stored hosts after a second sweep = %v, want %v", got, want)
	}
}

func TestSweepStatus(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newPGFixture(t)

	t.Run("every step failed", func(t *testing.T) {
		eng := f.start(t, "sweep-fail", `{"cidrs":["192.0.2.0/30"]}`)
		bus := &recordingBus{}
		// No tools registered: every call fails.
		res, err := New(newFakeTools().srv, f.hosts, f.engagements, bus, nil).Sweep(ctx, eng.ID, "quick")
		if err != nil {
			t.Fatal(err)
		}
		if res.StepsRun != 2 || res.StepErrors != 2 || res.TargetsScanned != 1 || res.HostsFound != 0 {
			t.Errorf("counters = %+v", res)
		}
		for _, s := range res.Targets[0].Steps {
			if !strings.Contains(s.Error, "not found") {
				t.Errorf("step %s error = %q", s.Tool, s.Error)
			}
		}
		sweeps := bus.events(events.TypeDiscoverySweep)
		if len(sweeps) != 1 || sweeps[0].Status != events.StatusFailed {
			t.Errorf("sweep events = %+v", sweeps)
		}
	})

	t.Run("no scope", func(t *testing.T) {
		eng := f.start(t, "sweep-empty", "")
		bus := &recordingBus{}
		res, err := New(newFakeTools().srv, f.hosts, f.engagements, bus, nil).Sweep(ctx, eng.ID, "full")
		if err != nil {
			t.Fatal(err)
		}
		if res.StepsRun != 0 || len(res.Targets) != 0 {
			t.Errorf("result = %+v", res)
		}
		sweeps := bus.events(events.TypeDiscoverySweep)
		if len(sweeps) != 1 || sweeps[0].Status != events.StatusCompleted {
			t.Errorf("sweep events = %+v", sweeps)
		}
	})
}

func TestSweepEngagementErrors(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newPGFixture(t)
	tools := newFakeTools()
	tools.add("nmap-advanced", "target", nil, nil)
	tools.add("nmap", "target", nil, nil)
	s := New(tools.srv, f.hosts, f.engagements, nil, nil)

	notArray := f.start(t, "scope-array", `["192.0.2.0/24"]`)
	// Valid for the discovery view, rejected by the sandbox scope decoder.
	badPolicy := f.start(t, "scope-policy", `{"cidrs":["192.0.2.0/30"],"dry_run":"yes"}`)

	cases := []struct {
		name string
		id   int64
		want string
	}{
		{"unknown engagement", notArray.ID + 1000, fmt.Sprintf("load engagement %d", notArray.ID+1000)},
		{"scope not an object", notArray.ID, fmt.Sprintf("parse engagement %d scope", notArray.ID)},
		{"scope fails sandbox decode", badPolicy.ID, fmt.Sprintf("bind engagement %d", badPolicy.ID)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := s.Sweep(ctx, tc.id, "quick")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
	if calls := tools.recorded(); len(calls) != 0 {
		t.Errorf("tools ran despite errors: %v", calls)
	}
}

func TestIngestStoreFailuresAndFallback(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newPGFixture(t)
	eng := f.start(t, "ingest", `{"cidrs":["192.0.2.0/24"]}`)

	core, logs := observer.New(zap.WarnLevel)
	bus := &recordingBus{}
	s := New(nil, f.hosts, f.engagements, bus, zap.New(core))

	// NUL bytes are rejected by Postgres text columns: one host and one
	// service fail to upsert, the rest still land.
	known := map[string]bool{}
	raw := strings.Join([]string{
		"Nmap scan report for bad\x00name",
		"Nmap scan report for 192.0.2.1",
		"22/tcp open ssh Open\x00SSH",
		"80/tcp open http",
		"Nmap scan report for host.example.com",
	}, "\n")
	if got := s.ingest(ctx, eng.ID, "nmap", "192.0.2.0/30", raw, known); len(got.hosts) != 2 || len(got.services) != 1 {
		t.Errorf("ingest = %+v, want 2 hosts and 1 service", got)
	}
	if n := logs.FilterMessage("discovery: upsert host failed").Len(); n != 1 {
		t.Errorf("host upsert warnings = %d, want 1", n)
	}
	if n := logs.FilterMessage("discovery: upsert service failed").Len(); n != 1 {
		t.Errorf("service upsert warnings = %d, want 1", n)
	}

	// Unparsed output records the step's own target, an address or a hostname.
	if got := s.ingest(ctx, eng.ID, "katana", "http://192.0.2.9:8080/", "crawled 3 urls", known); len(got.hosts) != 1 || len(got.services) != 0 {
		t.Errorf("fallback ingest = %+v, want the target host", got)
	}
	if got := s.ingest(ctx, eng.ID, "whois", "app.example.com", "Registrar: Example", known); !got.hosts["app.example.com"] {
		t.Errorf("hostname fallback ingest = %+v, want the hostname recorded", got)
	}
	if got := s.ingest(ctx, eng.ID, "katana", "https://*.example.com/", "nothing", known); len(got.hosts) != 0 {
		t.Errorf("a wildcard target was recorded as a host: %+v", got)
	}
	// A hostname already recorded (here by the nmap output above) is not added again.
	if got := s.ingest(ctx, eng.ID, "dns_lookup", "HOST.example.com", "A 192.0.2.77", known); len(got.hosts) != 0 {
		t.Errorf("a known hostname was recorded again: %+v", got)
	}

	want := map[string]string{
		"192.0.2.1":        "|discovery:nmap|80/tcp/http=",
		"host.example.com": "host.example.com|discovery:nmap|",
		"192.0.2.9":        "|discovery:katana|",
		"app.example.com":  "app.example.com|discovery:whois|",
	}
	if got := f.storedHosts(t, eng.ID); !reflect.DeepEqual(got, want) {
		t.Errorf("stored hosts = %v\nwant %v", got, want)
	}
	if n := len(bus.events(events.TypeDiscoveryHost)); n != 4 {
		t.Errorf("host events = %d, want 4", n)
	}
}
