package detevents

import (
	"context"
	"errors"
	"testing"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/sigma"
)

func TestWindowedEvents(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	rows := []pgdb.HTTPExchange{
		{Host: "h", Path: "/in", StartedAt: t0.Add(1 * time.Minute)},
		{Host: "h", Path: "/out", StartedAt: t0.Add(30 * time.Minute)},
		{Host: "h", Path: "/edge", StartedAt: t0},
	}
	c := NewCollector(fakeExchanges{rows: rows}, fakeStore{blobs: map[string][]byte{}}, Sources{})
	windows := []TimeWindow{{Start: t0, End: t0.Add(5 * time.Minute)}}
	inside, outside, err := c.WindowedEvents(context.Background(), 1, windows)
	if err != nil {
		t.Fatal(err)
	}
	if len(inside) != 2 || len(outside) != 1 {
		t.Fatalf("inside=%d outside=%d", len(inside), len(outside))
	}
	if inside[0].LogSource.Category != "webserver" {
		t.Errorf("want webserver category, got %q", inside[0].LogSource.Category)
	}
	if outside[0].Fields["uri"] != "/out" {
		t.Errorf("wrong event outside the window: %v", outside[0].Fields)
	}

	// An open-ended window (zero End) catches everything at or after its start.
	in, _, _ := c.WindowedEvents(context.Background(), 1, []TimeWindow{{Start: t0}})
	if len(in) != 3 {
		t.Errorf("open-ended window should catch all, got %d", len(in))
	}

	// A nil collector yields nothing.
	var nc *Collector
	if in, out, err := nc.WindowedEvents(context.Background(), 1, windows); in != nil || out != nil || err != nil {
		t.Errorf("nil collector: %v %v %v", in, out, err)
	}
}

type fakeExchanges struct{ rows []pgdb.HTTPExchange }

func (f fakeExchanges) List(_ context.Context, _ pgdb.ListHTTPExchangesInput) ([]pgdb.HTTPExchange, error) {
	return f.rows, nil
}

type fakeStore struct{ blobs map[string][]byte }

func (f fakeStore) Get(sha string) ([]byte, error) {
	b, ok := f.blobs[sha]
	if !ok {
		return nil, errors.New("not found")
	}
	return b, nil
}

func status(n int) *int { return &n }

const exchangeDocJSON = `{"url":"https://app.example.com/admin?id=1%20OR%201=1",` +
	`"request":{"headers":{"User-Agent":["sqlmap/1.5"],"Referer":["http://ref"],"Content-Type":["application/json"]}}}`

func collectorWith(row pgdb.HTTPExchange, doc []byte) *Collector {
	store := fakeStore{blobs: map[string][]byte{}}
	if doc != nil {
		store.blobs[row.EvidenceSHA256] = doc
	}
	return NewCollector(fakeExchanges{rows: []pgdb.HTTPExchange{row}}, store, Sources{})
}

func TestEventsFromHTTPExchange(t *testing.T) {
	t.Parallel()
	row := pgdb.HTTPExchange{
		Method: "POST", Host: "app.example.com", Path: "/admin", Status: status(200),
		Protocol: "HTTP/2.0", EvidenceSHA256: "sha-1",
	}
	events, err := collectorWith(row, []byte(exchangeDocJSON)).Events(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 {
		t.Fatalf("want one event per category (webserver, proxy), got %d", len(events))
	}
	cats := map[string]bool{}
	for _, e := range events {
		cats[e.LogSource.Category] = true
		f := e.Fields
		if f["method"] != "POST" || f["host"] != "app.example.com" || f["uri"] != "/admin" ||
			f["status"] != "200" || f["protocol"] != "HTTP/2.0" {
			t.Errorf("row fields = %v", f)
		}
		if f["query"] != "id=1%20OR%201=1" || f["user_agent"] != "sqlmap/1.5" ||
			f["referer"] != "http://ref" || f["content_type"] != "application/json" {
			t.Errorf("document fields = %v", f)
		}
	}
	if !cats["webserver"] || !cats["proxy"] {
		t.Errorf("categories = %v, want both webserver and proxy", cats)
	}
}

func TestEventsWithoutDocument(t *testing.T) {
	t.Parallel()
	row := pgdb.HTTPExchange{Method: "GET", Host: "h", Path: "/", Status: status(404), EvidenceSHA256: "missing"}
	events, err := collectorWith(row, nil).Events(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	// The row still yields events; the document-only fields are simply absent.
	f := events[0].Fields
	if f["method"] != "GET" || f["status"] != "404" {
		t.Errorf("row fields = %v", f)
	}
	if _, ok := f["user_agent"]; ok {
		t.Errorf("no document means no user_agent, got %v", f)
	}
}

func TestEventsFeedSigma(t *testing.T) {
	t.Parallel()
	row := pgdb.HTTPExchange{Method: "POST", Host: "app.example.com", Path: "/admin", Status: status(200), EvidenceSHA256: "sha-1"}
	events, err := collectorWith(row, []byte(exchangeDocJSON)).Events(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	rule, err := sigma.Parse([]byte("logsource: {category: webserver}\ndetection: {sel: {user_agent|contains: sqlmap}, condition: sel}"))
	if err != nil {
		t.Fatal(err)
	}
	cr, err := sigma.Compile(rule)
	if err != nil {
		t.Fatal(err)
	}
	var fired int
	for _, e := range events {
		if ok, _ := cr.Match(e); ok {
			fired++
		}
	}
	if fired != 1 {
		t.Errorf("the webserver rule should fire on exactly the webserver event, fired %d", fired)
	}
}

type erroringExchanges struct{}

func (erroringExchanges) List(context.Context, pgdb.ListHTTPExchangesInput) ([]pgdb.HTTPExchange, error) {
	return nil, errors.New("db down")
}

func TestEventsListError(t *testing.T) {
	t.Parallel()
	c := NewCollector(erroringExchanges{}, fakeStore{}, Sources{})
	if _, err := c.Events(context.Background(), 1); err == nil {
		t.Error("a list error should surface")
	}
}

func TestEventsEdgeCases(t *testing.T) {
	t.Parallel()
	// A row with no evidence document, and a row whose document is not JSON:
	// both still yield events from the row's own fields.
	rows := []pgdb.HTTPExchange{
		{Method: "GET", Host: "h1", Path: "/a", EvidenceSHA256: ""},
		{Method: "GET", Host: "h2", Path: "/b", EvidenceSHA256: "sha-bad"},
	}
	store := fakeStore{blobs: map[string][]byte{"sha-bad": []byte("not json")}}
	events, err := NewCollector(fakeExchanges{rows: rows}, store, Sources{}).Events(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != len(rows)*len(httpCategories) {
		t.Fatalf("got %d events", len(events))
	}
	for _, e := range events {
		if _, ok := e.Fields["query"]; ok {
			t.Errorf("no readable document should mean no query field: %v", e.Fields)
		}
	}
}

func TestNotEvaluable(t *testing.T) {
	t.Parallel()
	evaluable := []string{"", "webserver", "proxy", "WebServer"}
	for _, c := range evaluable {
		if r := NotEvaluable(sigma.LogSource{Category: c}); r != "" {
			t.Errorf("category %q should be evaluable, got %q", c, r)
		}
	}
	for _, c := range []string{"dns", "registry_event", "network_connection"} {
		if NotEvaluable(sigma.LogSource{Category: c}) == "" {
			t.Errorf("category %q has no recorded evidence and should not be evaluable", c)
		}
	}
}

func TestNewCollectorNil(t *testing.T) {
	t.Parallel()
	if NewCollector(nil, fakeStore{}, Sources{}) != nil || NewCollector(fakeExchanges{}, nil, Sources{}) != nil {
		t.Error("a collector needs both an exchange index and a store")
	}
	var c *Collector
	if ev, err := c.Events(context.Background(), 1); ev != nil || err != nil {
		t.Errorf("nil collector Events = %v, %v", ev, err)
	}
}
