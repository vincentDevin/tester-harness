// Package detevents turns an engagement's recorded evidence into flat Sigma
// events, so the sigma evaluator can grade detection rules against what the
// harness actually recorded — offline, with no live SIEM.
//
// # Events and fields
//
// Captured HTTP exchanges become events under the webserver and proxy
// logsource categories (each exchange is emitted under both, so a rule written
// for either fires). Their documented fields are:
//
//	method        the request method
//	uri           the request URI path
//	query         the request URI query, raw, without the leading '?'
//	host          the request host
//	status        the response status code, as text
//	protocol      the protocol the client spoke (e.g. HTTP/2.0), when known
//	user_agent    the User-Agent request header, when present
//	referer       the Referer request header, when present
//	content_type  the Content-Type request header, when present
//
// What a beacon or persistence test did on its box becomes process_creation
// and file_event events, as a sensor there would log them:
//
//	process_creation  the deploy command, once it ran, and the teardown, once
//	                  it ran: Image (the interpreter's conventional path) and
//	                  CommandLine (the interpreter, its run flag, the command)
//	                  under the box's OS as the logsource product (linux,
//	                  windows, macos)
//	file_event        each file the technique writes: TargetFilename, as the
//	                  technique names it with $HOME unexpanded, and Image
//
// A run of the native HTTP/2 engine (h2-probe, h2-request, h2-resilience,
// h2-smuggle) becomes a proxy event carrying what every connection it opened
// showed an HTTP/2-terminating edge:
//
//	host            the target the run named
//	h2_fingerprint  the engine's Akamai-format client fingerprint
//
// # The honest boundary
//
// One process_creation event stands for each command the harness ran, under
// its interpreter; the child processes a command starts (crontab, curl, reg,
// schtasks) are not listed one by one. A file path keeps $HOME unexpanded, so
// a rule that matches the path's end or a part of it fires, and one anchored
// on an absolute home directory cannot. Registry values and a crontab spool,
// whose location the harness doesn't know, are not file events.
//
// The harness records no DNS resolver log, so rules whose logsource names dns
// (or any other category) have no events to grade. [NotEvaluable] reports
// that, rather than letting a rule silently never fire — the honest boundary
// of a self-assessment.
package detevents

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"tester-harness/internal/beacontest"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/h2engine"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/sigma"
)

// maxExchanges bounds how many exchanges one engagement contributes, so a very
// long capture cannot make the event set unbounded.
const maxExchanges = 100000

// httpCategories are the categories a captured HTTP exchange is emitted under.
var httpCategories = []string{"proxy", "webserver"}

// Categories are the Sigma logsource categories the harness records evidence
// for. A rule for any other category is not evaluable (see [NotEvaluable]).
var Categories = []string{"proxy", "webserver", "process_creation", "file_event"}

// exchangeLister reads an engagement's captured HTTP exchanges; *pgdb.HTTPExchanges
// satisfies it.
type exchangeLister interface {
	List(ctx context.Context, in pgdb.ListHTTPExchangesInput) ([]pgdb.HTTPExchange, error)
}

// testLister reads an engagement's beacon and persistence tests;
// *pgdb.PersistenceTests satisfies it.
type testLister interface {
	ListByEngagement(ctx context.Context, engagementID int64) ([]pgdb.PersistenceTest, error)
}

// runLister reads an engagement's tool runs; *pgdb.ToolRuns satisfies it.
type runLister interface {
	ListForEngagement(ctx context.Context, engagementID int64, limit int) ([]pgdb.ToolRun, error)
}

// Sources are the evidence a collector can do without: with none, only
// captured HTTP becomes events.
type Sources struct {
	Tests testLister // beacon tests: process_creation and file_event
	Runs  runLister  // native HTTP/2 engine runs: the client fingerprint
}

// h2EngineTools are the tools that speak HTTP/2 through internal/h2engine.
var h2EngineTools = map[string]bool{"h2-probe": true, "h2-request": true, "h2-resilience": true, "h2-smuggle": true}

// maxRuns bounds how many tool runs one engagement contributes.
const maxRuns = 10000

// blobReader reads a stored evidence document by its address; *evidence.Store
// satisfies it.
type blobReader interface {
	Get(shaOrAddress string) ([]byte, error)
}

// Collector turns an engagement's recorded evidence into Sigma events.
type Collector struct {
	exchanges exchangeLister
	store     blobReader
	tests     testLister
	runs      runLister
}

// NewCollector returns a collector over the exchange index and the evidence
// store, plus whichever optional sources are set, or nil if the exchange index
// or the store is missing.
func NewCollector(exchanges exchangeLister, store blobReader, more Sources) *Collector {
	if exchanges == nil || store == nil {
		return nil
	}
	c := &Collector{exchanges: exchanges, store: store}
	if p, ok := more.Tests.(*pgdb.PersistenceTests); more.Tests != nil && (!ok || p != nil) {
		c.tests = more.Tests
	}
	if p, ok := more.Runs.(*pgdb.ToolRuns); more.Runs != nil && (!ok || p != nil) {
		c.runs = more.Runs
	}
	return c
}

// Events returns every Sigma event the harness recorded for the engagement: its
// captured HTTP exchanges under the webserver and proxy categories, and its
// beacon tests' commands and files under process_creation and file_event.
func (c *Collector) Events(ctx context.Context, engagementID int64) ([]sigma.Event, error) {
	if c == nil {
		return nil, nil
	}
	rows, err := c.exchanges.List(ctx, pgdb.ListHTTPExchangesInput{EngagementID: engagementID, Limit: maxExchanges})
	if err != nil {
		return nil, fmt.Errorf("detevents: list http exchanges: %w", err)
	}
	events := make([]sigma.Event, 0, len(rows)*len(httpCategories))
	for _, row := range rows {
		fields := httpFields(row, c.readDocument(row.EvidenceSHA256))
		for _, cat := range httpCategories {
			events = append(events, sigma.Event{LogSource: sigma.LogSource{Category: cat}, Fields: fields})
		}
	}
	if c.tests != nil {
		tests, err := c.tests.ListByEngagement(ctx, engagementID)
		if err != nil {
			return nil, fmt.Errorf("detevents: list beacon tests: %w", err)
		}
		for _, t := range tests {
			events = append(events, testEvents(t)...)
		}
	}
	if c.runs != nil {
		runs, err := c.runs.ListForEngagement(ctx, engagementID, maxRuns)
		if err != nil {
			return nil, fmt.Errorf("detevents: list tool runs: %w", err)
		}
		fingerprint := h2engine.ClientFingerprint()
		for _, r := range runs {
			if !h2EngineTools[r.ToolName] {
				continue
			}
			target, _ := r.Args["target"].(string)
			events = append(events, sigma.Event{LogSource: sigma.LogSource{Category: "proxy"},
				Fields: map[string]string{"host": target, "h2_fingerprint": fingerprint}})
		}
	}
	return events, nil
}

// sigmaProduct is the box's OS as Sigma names a logsource product (linux,
// windows, macos), from the test's technique; "" when the technique is gone.
func sigmaProduct(techniqueID string) string {
	tech, ok := beacontest.Lookup(techniqueID)
	if !ok {
		return ""
	}
	if tech.OS == "darwin" {
		return "macos"
	}
	return tech.OS
}

// testEvents are what a beacon or persistence test did on its box. The deploy
// command ran unless the test is still pending; its teardown ran once the test
// was torn down or reaped, or when it failed (a failed deploy is cleaned up,
// and a failed teardown ran too); the technique's files exist once the deploy
// succeeded. A test recorded before commands were kept yields nothing.
func testEvents(t pgdb.PersistenceTest) []sigma.Event {
	if t.DeployCmd == "" || t.Interpreter == "" || t.Status == "pending" {
		return nil
	}
	image := beacontest.InterpreterImage(t.Interpreter)
	product := sigmaProduct(t.TechniqueID)
	process := func(command string) sigma.Event {
		return sigma.Event{LogSource: sigma.LogSource{Category: "process_creation", Product: product}, Fields: map[string]string{
			"Image":       image,
			"CommandLine": t.Interpreter + " " + sandbox.ShellExecFlag(t.Interpreter) + " " + command,
		}}
	}
	out := []sigma.Event{process(t.DeployCmd)}
	if t.TornDownAt != nil || t.Status == "failed" {
		out = append(out, process(t.TeardownCmd))
	}
	if t.DeployedAt != nil {
		for _, f := range t.Files {
			out = append(out, sigma.Event{LogSource: sigma.LogSource{Category: "file_event", Product: product},
				Fields: map[string]string{"TargetFilename": f, "Image": image}})
		}
	}
	return out
}

// TimeWindow is the [Start, End] interval of a technique run (an observation);
// a zero End means open-ended.
type TimeWindow struct {
	Start time.Time
	End   time.Time
}

// WindowedEvents lists the engagement's captured HTTP exchanges and returns
// each as one webserver Sigma event, split by whether the exchange started
// within any of the windows (inside) or not (outside). It is the evidence split
// detection generation uses: the inside set is a technique's positive events,
// the outside set the engagement's baseline. One category is emitted, since
// generation keys on a single logsource.
func (c *Collector) WindowedEvents(ctx context.Context, engagementID int64, windows []TimeWindow) (inside, outside []sigma.Event, err error) {
	if c == nil {
		return nil, nil, nil
	}
	rows, err := c.exchanges.List(ctx, pgdb.ListHTTPExchangesInput{EngagementID: engagementID, Limit: maxExchanges})
	if err != nil {
		return nil, nil, fmt.Errorf("detevents: list http exchanges: %w", err)
	}
	for _, row := range rows {
		event := sigma.Event{
			LogSource: sigma.LogSource{Category: "webserver"},
			Fields:    httpFields(row, c.readDocument(row.EvidenceSHA256)),
		}
		if inAnyWindow(row.StartedAt, windows) {
			inside = append(inside, event)
		} else {
			outside = append(outside, event)
		}
	}
	return inside, outside, nil
}

// inAnyWindow reports whether t falls within any window; a window with a zero
// End is open-ended.
func inAnyWindow(t time.Time, windows []TimeWindow) bool {
	for _, w := range windows {
		if t.Before(w.Start) {
			continue
		}
		if w.End.IsZero() || !t.After(w.End) {
			return true
		}
	}
	return false
}

// NotEvaluable reports why rules for a logsource cannot be graded against
// recorded evidence, or "" when they can. A rule with no category is evaluable
// (it applies to any event); a category the harness records no evidence for is
// not.
func NotEvaluable(ls sigma.LogSource) string {
	if ls.Category == "" {
		return ""
	}
	for _, c := range Categories {
		if strings.EqualFold(ls.Category, c) {
			return ""
		}
	}
	return fmt.Sprintf("the harness records no %q evidence (only captured HTTP exchanges, as webserver and proxy, "+
		"and its beacon tests' commands and files, as process_creation and file_event)", ls.Category)
}

// readDocument fetches an exchange's stored document, returning nil when it is
// absent or unreadable; the row's own fields still yield an event.
func (c *Collector) readDocument(sha string) []byte {
	if sha == "" {
		return nil
	}
	data, err := c.store.Get(sha)
	if err != nil {
		return nil
	}
	return data
}

// exchangeDoc mirrors the fields of the stored HTTP-exchange document this
// package reads. It decodes only what the events need.
type exchangeDoc struct {
	URL     string `json:"url"`
	Request *struct {
		Headers http.Header `json:"headers"`
	} `json:"request"`
}

// httpFields builds an event's fields from the indexed row (method, host, uri,
// status, protocol) enriched by the document (query and request headers).
func httpFields(row pgdb.HTTPExchange, document []byte) map[string]string {
	fields := map[string]string{
		"method": row.Method,
		"host":   row.Host,
		"uri":    row.Path,
	}
	if row.Status != nil {
		fields["status"] = strconv.Itoa(*row.Status)
	}
	setIf(fields, "protocol", row.Protocol)

	if len(document) == 0 {
		return fields
	}
	var doc exchangeDoc
	if json.Unmarshal(document, &doc) != nil {
		return fields
	}
	if u, err := url.Parse(doc.URL); err == nil {
		setIf(fields, "query", u.RawQuery)
	}
	if doc.Request != nil {
		setIf(fields, "user_agent", doc.Request.Headers.Get("User-Agent"))
		setIf(fields, "referer", doc.Request.Headers.Get("Referer"))
		setIf(fields, "content_type", doc.Request.Headers.Get("Content-Type"))
	}
	return fields
}

func setIf(m map[string]string, key, value string) {
	if value != "" {
		m[key] = value
	}
}
