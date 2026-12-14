package detevents

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"tester-harness/internal/beacontest"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/sigma"
)

type fakeTests struct {
	tests []pgdb.PersistenceTest
	err   error
}

func (f fakeTests) ListByEngagement(context.Context, int64) ([]pgdb.PersistenceTest, error) {
	return f.tests, f.err
}

// rendered is a catalog technique as the engine records it at deploy.
func rendered(t *testing.T, id, status string, deployed, tornDown bool) pgdb.PersistenceTest {
	t.Helper()
	tech, ok := beacontest.Lookup(id)
	if !ok {
		t.Fatalf("no technique %s", id)
	}
	r := tech.Render("m1", "http://198.51.100.7:8999")
	pt := pgdb.PersistenceTest{TechniqueID: id, Status: status, DeployCmd: r.Deploy, TeardownCmd: r.Teardown,
		Interpreter: beacontest.Interpreter(tech.OS), Files: r.Files}
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if deployed {
		pt.DeployedAt = &at
	}
	if tornDown {
		pt.TornDownAt = &at
	}
	return pt
}

func rule(t *testing.T, src string) sigma.CompiledRule {
	t.Helper()
	r, err := sigma.Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	cr, err := sigma.Compile(r)
	if err != nil {
		t.Fatal(err)
	}
	return cr
}

func fires(cr sigma.CompiledRule, events []sigma.Event) bool {
	for _, e := range events {
		if ok, _ := cr.Match(e); ok {
			return true
		}
	}
	return false
}

// A beacon test's recorded commands and files fire stock-style process and
// file rules, as a sensor on the box would have seen them.
func TestBeaconTestsBecomeProcessAndFileEvents(t *testing.T) {
	t.Parallel()
	tests := []pgdb.PersistenceTest{
		rendered(t, "linux-cron-beacon", "torn_down", true, true),
		rendered(t, "linux-shellrc-beacon", "deployed", true, false),
		rendered(t, "windows-schtask", "proven", true, false),
		rendered(t, "macos-launchagent", "failed", false, false),
		rendered(t, "masqueraded-process-name", "pending", false, false),
		{TechniqueID: "linux-cron-beacon", Status: "torn_down"}, // recorded before commands were kept
	}
	c := NewCollector(fakeExchanges{}, fakeStore{blobs: map[string][]byte{}}, Sources{Tests: fakeTests{tests: tests}})
	events, err := c.Events(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	count := map[string]int{}
	for _, e := range events {
		count[e.LogSource.Category]++
	}
	// cron: deploy + teardown; shellrc: deploy; schtask: deploy; launchagent
	// (a failed deploy, cleaned up): deploy + teardown; pending and legacy: none.
	if count["process_creation"] != 6 || count["file_event"] != 2 || len(events) != 8 {
		t.Fatalf("events by category = %v (total %d)", count, len(events))
	}

	cron := rule(t, `title: crontab persistence
logsource: {category: process_creation, product: linux}
detection:
  selection:
    Image|endswith: /sh
    CommandLine|contains|all: [crontab, curl]
  condition: selection`)
	shellrc := rule(t, `title: shell profile modified
logsource: {category: file_event, product: linux}
detection:
  selection:
    TargetFilename|endswith: /.bashrc
  condition: selection`)
	schtask := rule(t, `title: scheduled task created by a shell
logsource: {category: process_creation, product: windows}
detection:
  selection:
    Image|endswith: \cmd.exe
    CommandLine|contains: schtasks /create
  file:
    TargetFilename|contains: \Windows\System32\Tasks\
  condition: selection or file`)
	for name, cr := range map[string]sigma.CompiledRule{"cron": cron, "shellrc": shellrc, "schtask": schtask} {
		if !fires(cr, events) {
			t.Errorf("the %s rule did not fire on the recorded tests", name)
		}
	}
	// A failed deploy wrote no files the harness can vouch for.
	launch := rule(t, `title: launch agent
logsource: {category: file_event}
detection:
  selection:
    TargetFilename|contains: /Library/LaunchAgents/
  condition: selection`)
	if fires(launch, events) {
		t.Error("a failed deploy produced a file event")
	}
	// $HOME stays unexpanded: a rule anchored on an absolute home can't fire.
	anchored := rule(t, `title: anchored
logsource: {category: file_event}
detection:
  selection:
    TargetFilename|startswith: /home/
  condition: selection`)
	if fires(anchored, events) {
		t.Error("an anchored home path matched an unexpanded $HOME")
	}
	for _, e := range events {
		if e.LogSource.Category == "process_creation" && !strings.Contains(e.Fields["CommandLine"], " -c ") &&
			!strings.Contains(e.Fields["CommandLine"], " /C ") {
			t.Errorf("command line %q lacks the interpreter's run flag", e.Fields["CommandLine"])
		}
	}
}

func TestBeaconTestListFailureSurfaces(t *testing.T) {
	t.Parallel()
	c := NewCollector(fakeExchanges{}, fakeStore{blobs: map[string][]byte{}}, Sources{Tests: fakeTests{err: errors.New("db down")}})
	if _, err := c.Events(context.Background(), 1); err == nil || !strings.Contains(err.Error(), "list beacon tests") {
		t.Errorf("Events = %v, want the list failure", err)
	}
	// A test whose technique has left the catalog still yields its command,
	// with no product to name.
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	retired := NewCollector(fakeExchanges{}, fakeStore{blobs: map[string][]byte{}}, Sources{Tests: fakeTests{tests: []pgdb.PersistenceTest{
		{TechniqueID: "retired", Status: "deployed", DeployCmd: "true", Interpreter: "sh", DeployedAt: &at}}}})
	if events, err := retired.Events(context.Background(), 1); err != nil || len(events) != 1 || events[0].LogSource.Product != "" {
		t.Errorf("retired technique events = %+v, %v", events, err)
	}
	var noTests *pgdb.PersistenceTests
	var noRuns *pgdb.ToolRuns
	if c := NewCollector(fakeExchanges{}, fakeStore{blobs: map[string][]byte{}}, Sources{Tests: noTests, Runs: noRuns}); c == nil || c.tests != nil || c.runs != nil {
		t.Errorf("nil stores must leave the collector HTTP-only, got %+v", c)
	}
}

// process_creation and file_event are evaluable now; dns still isn't, and the
// reason says what the harness does record.
func TestEvaluableCategories(t *testing.T) {
	t.Parallel()
	for _, cat := range []string{"process_creation", "file_event", "webserver", "proxy", ""} {
		if why := NotEvaluable(sigma.LogSource{Category: cat}); why != "" {
			t.Errorf("%q not evaluable: %s", cat, why)
		}
	}
	why := NotEvaluable(sigma.LogSource{Category: "dns"})
	if !strings.Contains(why, `"dns"`) || !strings.Contains(why, "process_creation and file_event") {
		t.Errorf("dns reason = %q", why)
	}
}

type fakeRuns struct {
	runs []pgdb.ToolRun
	err  error
}

func (f fakeRuns) ListForEngagement(context.Context, int64, int) ([]pgdb.ToolRun, error) {
	return f.runs, f.err
}

// A run of the native HTTP/2 engine carries the fingerprint every connection
// it opened showed, so the harness's own h2 signature fires on it; other
// tools' runs carry none.
func TestH2EngineRunsCarryTheFingerprint(t *testing.T) {
	t.Parallel()
	runs := []pgdb.ToolRun{
		{ToolName: "h2-probe", Args: map[string]any{"target": "api.example.com:443"}},
		{ToolName: "nmap", Args: map[string]any{"target": "192.0.2.10"}},
		{ToolName: "h2-resilience", Args: map[string]any{"target": "api.example.com:443"}},
	}
	c := NewCollector(fakeExchanges{}, fakeStore{blobs: map[string][]byte{}}, Sources{Runs: fakeRuns{runs: runs}})
	events, err := c.Events(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 {
		t.Fatalf("events = %+v, want one per HTTP/2 engine run", events)
	}
	own := rule(t, `title: own h2 fingerprint
logsource: {category: proxy}
detection:
  sel:
    h2_fingerprint|re: '^1:4096;6:65536\|0\|0\|m,s,a,p$'
  condition: sel`)
	for _, e := range events {
		if ok, _ := own.Match(e); !ok || e.Fields["host"] != "api.example.com:443" {
			t.Errorf("event %+v: the own h2 rule fired %v", e.Fields, ok)
		}
	}
	failing := NewCollector(fakeExchanges{}, fakeStore{blobs: map[string][]byte{}}, Sources{Runs: fakeRuns{err: errors.New("db down")}})
	if _, err := failing.Events(context.Background(), 1); err == nil || !strings.Contains(err.Error(), "list tool runs") {
		t.Errorf("Events = %v, want the list failure", err)
	}
}
