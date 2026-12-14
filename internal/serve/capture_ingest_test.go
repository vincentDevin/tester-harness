package serve

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"tester-harness/internal/capture"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/evidence"
	"tester-harness/internal/grpcwire"
	"tester-harness/internal/redact"
	"tester-harness/internal/toolapi"
)

type fakeExchangeIndex struct {
	mu  sync.Mutex
	got []pgdb.RecordHTTPExchangeInput
	err error
}

func (f *fakeExchangeIndex) Record(_ context.Context, in pgdb.RecordHTTPExchangeInput) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.got = append(f.got, in)
	return f.err == nil, f.err
}

func (f *fakeExchangeIndex) byCapture() map[string]pgdb.RecordHTTPExchangeInput {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]pgdb.RecordHTTPExchangeInput{}
	for _, in := range f.got {
		out[in.CaptureID] = in
	}
	return out
}

// newIngest is an ingest over a real evidence store and a scripted spool.
func newIngest(t *testing.T, spool [][]capture.Exchange, drainErr error) (*captureIngest, *fakeExchangeIndex, *observer.ObservedLogs, *sync.WaitGroup, string) {
	t.Helper()
	dir := t.TempDir()
	store, err := evidence.New(dir, evidence.DefaultMaxBlobBytes, redact.New(nil), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	scope, err := capture.ParseScope("198.51.100.0/24", "app.example.com")
	if err != nil {
		t.Fatal(err)
	}
	core, logs := observer.New(zap.InfoLevel)
	index := &fakeExchangeIndex{}
	var wg sync.WaitGroup
	var mu sync.Mutex
	c := &captureIngest{
		drain: func(context.Context, int64, int) ([]capture.Exchange, error) {
			mu.Lock()
			defer mu.Unlock()
			if len(spool) == 0 {
				return nil, drainErr
			}
			batch := spool[0]
			spool = spool[1:]
			if len(spool) == 0 {
				return batch, drainErr
			}
			return batch, nil
		},
		scope: func(context.Context, int64) (capture.Scope, bool, error) { return scope, true, nil },
		store: store, index: index, log: zap.New(core), wait: wg.Done,
	}
	return c, index, logs, &wg, dir
}

func execInfo(id, status string, start time.Time, end *time.Time) toolapi.ExecInfo {
	return toolapi.ExecInfo{EngagementID: 4, Exec: &toolapi.ToolExecution{ID: id, Status: status, StartTime: start, EndTime: end}}
}

func readDocument(t *testing.T, dir, sha string) exchangeDocument {
	t.Helper()
	var found []byte
	_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasPrefix(d.Name(), sha) {
			found, _ = os.ReadFile(path)
		}
		return nil
	})
	var doc exchangeDocument
	if err := json.Unmarshal(found, &doc); err != nil {
		t.Fatalf("document %s: %v (%q)", sha, err, found)
	}
	return doc
}

// A finished call drains the spool: in-scope exchanges are stored masked and
// indexed with the call that held them; the rest are dropped.
func TestCaptureIngestRecordsWhatTheScopeAllows(t *testing.T) {
	t.Parallel()
	start := time.Now().Add(-time.Minute)
	end := start.Add(30 * time.Second)
	in := start.Add(10 * time.Second)
	spool := [][]capture.Exchange{{
		{ID: "text", StartedAt: in, Host: "app.example.com", Method: "POST", URL: "https://app.example.com/login?x=1", Status: 200,
			RequestHeaders: http.Header{"Authorization": {"Bearer leaked"}}, RequestBody: []byte(`{"user":"a"}`),
			ResponseHeaders: http.Header{"Set-Cookie": {"s=1"}}, ResponseBody: []byte("ok")},
		{ID: "binary", StartedAt: in, Host: "198.51.100.7", Method: "GET", URL: "http://198.51.100.7/logo", Status: 200,
			ResponseHeaders: http.Header{}, ResponseBody: []byte{0xff, 0xd8, 0x00, 0x9f}},
		{ID: "tunnel", StartedAt: end.Add(time.Minute), Host: "app.example.com", Tunnelled: true, Bytes: 512},
		{ID: "outside", StartedAt: in, Host: "crt.sh", Method: "GET", URL: "https://crt.sh/?q=x", Status: 200},
	}}
	c, index, logs, wg, dir := newIngest(t, spool, nil)

	c.observe(execInfo("exec-1", events.StatusRunning, start, nil))
	wg.Add(1)
	c.observe(execInfo("exec-1", events.StatusCompleted, start, &end))
	wg.Wait()

	got := index.byCapture()
	if len(got) != 3 || logs.FilterMessageSnippet("outside the engagement's scope").Len() != 1 {
		t.Fatalf("recorded %v", got)
	}
	text := got["text"]
	if text.ExecutionID != "exec-1" || text.ExecutionMatch != pgdb.ExecutionMatchSole || text.Path != "/login" || *text.Status != 200 {
		t.Errorf("text exchange = %+v", text)
	}
	doc := readDocument(t, dir, text.EvidenceSHA256)
	if doc.Request.Headers.Get("Authorization") != "[masked]" || doc.Response.Headers.Get("Set-Cookie") != "[masked]" || doc.Request.Body != `{"user":"a"}` {
		t.Errorf("document = %+v / %+v", doc.Request, doc.Response)
	}
	binary := got["binary"]
	if bdoc := readDocument(t, dir, binary.EvidenceSHA256); bdoc.Response.BodySHA256 == "" || bdoc.Response.Body != "" ||
		len(binary.Bodies) != 1 || binary.Bodies[0].SHA256 != bdoc.Response.BodySHA256 {
		t.Errorf("a binary body must be a blob of its own: %+v, %+v", bdoc.Response, binary.Bodies)
	}
	if tunnel := got["tunnel"]; !tunnel.Tunnelled || tunnel.ExecutionMatch != pgdb.ExecutionMatchNone || tunnel.Status != nil {
		t.Errorf("tunnelled exchange outside any call = %+v", tunnel)
	}
}

// A gRPC call over HTTP/2 is stored legible: its protocol, connection and
// trailers, and a grpc section naming the method, the status it ended with
// and its messages read without their schema. The index keeps the status.
func TestCaptureIngestReadsGRPC(t *testing.T) {
	t.Parallel()
	start := time.Now().Add(-time.Minute)
	end := start.Add(30 * time.Second)
	frame := grpcwire.Append(nil, grpcwire.Frame{Data: []byte{0x0a, 0x03, 'b', 'o', 'b'}})
	grpcHeaders := http.Header{"Content-Type": {"application/grpc"}}
	spool := [][]capture.Exchange{{
		{ID: "call", StartedAt: start.Add(time.Second), Host: "app.example.com", Protocol: "HTTP/2.0", ConnID: "conn-1",
			Method: "POST", URL: "https://app.example.com/pkg.v1.Users/Get", Status: 200,
			RequestHeaders: grpcHeaders, RequestBody: frame, ResponseHeaders: grpcHeaders,
			ResponseTrailers: http.Header{"Grpc-Status": {"7"}, "Grpc-Message": {"no%20access"}, "Set-Cookie": {"s=1"}}},
		{ID: "plain", StartedAt: start.Add(time.Second), Host: "app.example.com", Protocol: "HTTP/1.1", Method: "GET",
			URL: "https://app.example.com/", Status: 200, ResponseHeaders: http.Header{}},
	}}
	c, index, _, wg, dir := newIngest(t, spool, nil)
	wg.Add(1)
	c.observe(execInfo("exec-1", events.StatusCompleted, start, &end))
	wg.Wait()

	got := index.byCapture()
	call := got["call"]
	if call.Protocol != "HTTP/2.0" || call.GRPCStatus == nil || *call.GRPCStatus != 7 || call.Path != "/pkg.v1.Users/Get" {
		t.Fatalf("indexed call = %+v", call)
	}
	doc := readDocument(t, dir, call.EvidenceSHA256)
	switch g := doc.GRPC; {
	case doc.Protocol != "HTTP/2.0" || doc.ConnID != "conn-1":
		t.Errorf("document = %+v", doc)
	case g == nil || g.Service != "pkg.v1.Users" || g.Method != "Get" || g.StatusName != "PERMISSION_DENIED" || g.Message != "no access":
		t.Errorf("grpc = %+v", g)
	case len(g.Request) != 1 || len(g.Request[0].Fields) != 1 || *g.Request[0].Fields[0].Text != "bob":
		t.Errorf("request frames = %+v", g.Request)
	case doc.Response.Trailers.Get("Grpc-Status") != "7" || doc.Response.Trailers.Get("Set-Cookie") != "[masked]":
		t.Errorf("response trailers = %v", doc.Response.Trailers)
	case doc.Request.BodyBytes != len(frame):
		t.Errorf("request body = %+v", doc.Request)
	}
	if plain := got["plain"]; plain.GRPCStatus != nil || readDocument(t, dir, plain.EvidenceSHA256).GRPC != nil {
		t.Errorf("plain HTTP read as gRPC: %+v", plain)
	}
}

// Overlapping calls name the later one, marked overlap.
func TestCaptureIngestAttributesOverlaps(t *testing.T) {
	t.Parallel()
	start := time.Now().Add(-time.Minute)
	at := start.Add(20 * time.Second)
	c, index, _, wg, _ := newIngest(t, [][]capture.Exchange{{{ID: "x", StartedAt: at, Host: "app.example.com", URL: "https://app.example.com/"}}}, nil)
	c.observe(execInfo("early", events.StatusRunning, start, nil))
	c.observe(execInfo("late", events.StatusRunning, start.Add(10*time.Second), nil))
	end := at.Add(time.Second)
	wg.Add(1)
	c.observe(execInfo("early", events.StatusFailed, start, &end))
	wg.Wait()
	if x := index.byCapture()["x"]; x.ExecutionID != "late" || x.ExecutionMatch != pgdb.ExecutionMatchOverlap {
		t.Errorf("overlap = %+v", x)
	}
}

// A full batch is followed by another; a failing drain keeps what it gave.
func TestCaptureIngestBatchesAndFailures(t *testing.T) {
	t.Parallel()
	full := make([]capture.Exchange, ingestBatch)
	for i := range full {
		full[i] = capture.Exchange{ID: fmt.Sprintf("f%03d", i), StartedAt: time.Now(), Host: "app.example.com"}
	}
	c, index, logs, wg, _ := newIngest(t, [][]capture.Exchange{full, {{ID: "last", StartedAt: time.Now(), Host: "app.example.com"}}}, errors.New("gateway gone"))
	wg.Add(1)
	c.observe(execInfo("e", events.StatusCompleted, time.Now(), nil))
	wg.Wait()
	if n := len(index.byCapture()); n != ingestBatch+1 {
		t.Errorf("recorded %d, want %d", n, ingestBatch+1)
	}
	if logs.FilterMessageSnippet("Could not drain").Len() != 1 {
		t.Error("a failing drain should warn")
	}

	// An index that refuses is logged; nothing else breaks.
	c, index, logs, wg, _ = newIngest(t, [][]capture.Exchange{{{ID: "y", StartedAt: time.Now(), Host: "app.example.com"}}}, nil)
	index.err = errors.New("db down")
	wg.Add(1)
	c.observe(execInfo("e", events.StatusCompleted, time.Now(), nil))
	wg.Wait()
	if logs.FilterMessageSnippet("Could not record a captured exchange").Len() != 1 {
		t.Error("a failing index should warn")
	}
}

// Nothing is drained for an engagement that does not capture or cannot be
// read, nor for calls outside an engagement.
func TestCaptureIngestSkips(t *testing.T) {
	t.Parallel()
	c, index, logs, wg, _ := newIngest(t, [][]capture.Exchange{{{ID: "z", StartedAt: time.Now(), Host: "app.example.com"}}}, nil)
	c.scope = func(context.Context, int64) (capture.Scope, bool, error) { return capture.Scope{}, false, nil }
	wg.Add(1)
	c.observe(execInfo("e", events.StatusCompleted, time.Now(), nil))
	wg.Wait()
	c.scope = func(context.Context, int64) (capture.Scope, bool, error) {
		return capture.Scope{}, false, errors.New("gone")
	}
	wg.Add(1)
	c.observe(execInfo("e2", events.StatusCompleted, time.Now(), nil))
	wg.Wait()
	if len(index.byCapture()) != 0 || logs.FilterMessageSnippet("Could not read the engagement").Len() != 1 {
		t.Errorf("drained for an engagement that does not capture: %v", index.byCapture())
	}
	c.observe(toolapi.ExecInfo{Exec: &toolapi.ToolExecution{ID: "unbound", Status: events.StatusCompleted}})
	c.observe(toolapi.ExecInfo{EngagementID: 4})
	var none *captureIngest
	none.observe(execInfo("e", events.StatusCompleted, time.Now(), nil))
}

// Calls that ended long ago stop claiming exchanges.
func TestCaptureIngestPrunes(t *testing.T) {
	t.Parallel()
	c, _, _, wg, _ := newIngest(t, nil, nil)
	old := time.Now().Add(-time.Hour)
	end := old.Add(time.Second)
	c.observe(execInfo("old", events.StatusRunning, old, nil))
	wg.Add(1)
	c.observe(execInfo("old", events.StatusCompleted, old, &end))
	wg.Wait()
	if id, match := c.attribute(4, old.Add(500*time.Millisecond)); id != "" || match != pgdb.ExecutionMatchNone {
		t.Errorf("a pruned call still claims exchanges: %q %q", id, match)
	}
}

// failingBlobs refuses one media type and stores the rest.
type failingBlobs struct {
	inner interface {
		PutBlob([]byte, string) (evidence.Ref, error)
	}
	refuse string
}

func (f failingBlobs) PutBlob(data []byte, mediaType string) (evidence.Ref, error) {
	if mediaType == f.refuse {
		return evidence.Ref{}, errors.New("disk full")
	}
	return f.inner.PutBlob(data, mediaType)
}

// An exchange whose body or document cannot be stored is logged and left out;
// the others are kept.
func TestCaptureIngestStoreFailures(t *testing.T) {
	t.Parallel()
	now := time.Now()
	binary := func(id string, req bool) capture.Exchange {
		ex := capture.Exchange{ID: id, StartedAt: now, Host: "app.example.com", URL: "https://app.example.com/"}
		if req {
			ex.RequestHeaders, ex.RequestBody = http.Header{}, []byte{0xff, 0xfe}
		} else {
			ex.ResponseHeaders, ex.ResponseBody = http.Header{}, []byte{0xff, 0xfe}
		}
		return ex
	}
	for _, c := range []struct {
		refuse string
		ex     capture.Exchange
		what   string
	}{
		{evidence.MediaOctetStream, binary("req", true), "the request body"},
		{evidence.MediaOctetStream, binary("resp", false), "the response body"},
		{exchangeMediaType, capture.Exchange{ID: "doc", StartedAt: now, Host: "app.example.com"}, "the document"},
		// A start time JSON cannot hold: the document does not encode.
		{"", capture.Exchange{ID: "year", StartedAt: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC), Host: "app.example.com"}, "the document"},
	} {
		ing, index, logs, wg, _ := newIngest(t, [][]capture.Exchange{{c.ex}}, nil)
		ing.store = failingBlobs{inner: ing.store, refuse: c.refuse}
		wg.Add(1)
		ing.observe(execInfo("e", events.StatusCompleted, now, nil))
		wg.Wait()
		if len(index.byCapture()) != 0 || logs.FilterMessage("Could not record a captured exchange: "+c.what).Len() != 1 {
			t.Errorf("%s: recorded %v", c.ex.ID, index.byCapture())
		}
	}
}

// A flush drains even when the RoE now in force no longer captures; a
// gateway that never captured is not worth a warning.
func TestCaptureIngestFlush(t *testing.T) {
	t.Parallel()
	ing, index, logs, wg, _ := newIngest(t, [][]capture.Exchange{{{ID: "kept", StartedAt: time.Now(), Host: "app.example.com"}}}, errors.New("no spool"))
	scope, _ := capture.ParseScope("", "app.example.com")
	ing.scope = func(context.Context, int64) (capture.Scope, bool, error) { return scope, false, nil }
	wg.Add(1)
	ing.flush(4)
	if _, ok := index.byCapture()["kept"]; !ok {
		t.Errorf("a flush under a RoE that stopped capturing lost %v", index.byCapture())
	}
	if logs.FilterMessageSnippet("Could not drain").Len() != 0 {
		t.Error("a gateway that does not capture should not warn")
	}
	var none *captureIngest
	none.flush(4)
}
