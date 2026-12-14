package postgres

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func exchangeBlob(seed string) EvidenceBlob {
	return EvidenceBlob{SHA256: strings.Repeat(seed, 64), Bytes: 120, MediaType: "application/vnd.harness.http-exchange+json"}
}

// An exchange is indexed once, with its document and bodies as its evidence.
func TestHTTPExchangesRecordOnce(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRoEFixture(t)
	eng := f.start(t, "capture", EngagementInProgress)
	store := NewHTTPExchanges(f.pool)
	status := 200
	in := RecordHTTPExchangeInput{Document: exchangeBlob("a"), Bodies: []EvidenceBlob{{SHA256: strings.Repeat("b", 64), Bytes: 9, MediaType: "application/octet-stream"}}}
	in.EngagementID, in.CaptureID, in.Method, in.Host, in.Path, in.Status = eng.ID, "C1", "GET", "app.example.com", "/login", &status
	in.StartedAt, in.DurationMS, in.EvidenceSHA256 = time.Now().UTC(), 12, in.Document.SHA256
	in.ExecutionID, in.ExecutionMatch = "exec-1", ExecutionMatchSole
	in.Error = strings.Repeat("x", 3000)

	if added, err := store.Record(ctx, in); err != nil || !added {
		t.Fatalf("first record = %v, %v", added, err)
	}
	if added, err := store.Record(ctx, in); err != nil || added {
		t.Fatalf("a capture id recorded twice = %v, %v", added, err)
	}
	var execID, match, errText string
	if err := f.pool.QueryRow(ctx, `SELECT execution_id, execution_match, error FROM harness.http_exchanges WHERE engagement_id = $1`, eng.ID).
		Scan(&execID, &match, &errText); err != nil || execID != "exec-1" || match != "sole" || len(errText) != maxHTTPExchangeErrorBytes {
		t.Errorf("row = %q %q %d, %v", execID, match, len(errText), err)
	}
	var refs int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM harness.evidence_refs WHERE engagement_id = $1 AND kind = 'http_exchange' AND ref_table = 'http_exchanges'`, eng.ID).
		Scan(&refs); err != nil || refs != 2 {
		t.Errorf("evidence references = %d, %v", refs, err)
	}

	// With no run to name, the match is none whatever was asked.
	none := in
	none.CaptureID, none.ExecutionID, none.ExecutionMatch = "C2", "", ExecutionMatchSole
	if added, err := store.Record(ctx, none); err != nil || !added {
		t.Fatalf("an unattributed exchange = %v, %v", added, err)
	}
	if err := f.pool.QueryRow(ctx, `SELECT execution_match FROM harness.http_exchanges WHERE capture_id = 'C2'`).Scan(&match); err != nil || match != "none" {
		t.Errorf("unattributed match = %q, %v", match, err)
	}
}

func TestHTTPExchangesRecordRefusals(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRoEFixture(t)
	eng := f.start(t, "capture-refusals", EngagementInProgress)
	store := NewHTTPExchanges(f.pool)
	valid := RecordHTTPExchangeInput{Document: exchangeBlob("c")}
	valid.EngagementID, valid.CaptureID, valid.Host, valid.StartedAt, valid.EvidenceSHA256 = eng.ID, "R1", "app.example.com", time.Now(), valid.Document.SHA256
	for name, mutate := range map[string]func(*RecordHTTPExchangeInput){
		"no engagement":      func(in *RecordHTTPExchangeInput) { in.EngagementID = 0 },
		"no capture id":      func(in *RecordHTTPExchangeInput) { in.CaptureID = " " },
		"no host":            func(in *RecordHTTPExchangeInput) { in.Host = "" },
		"document mismatch":  func(in *RecordHTTPExchangeInput) { in.EvidenceSHA256 = strings.Repeat("d", 64) },
		"an unknown match":   func(in *RecordHTTPExchangeInput) { in.ExecutionID, in.ExecutionMatch = "e", "maybe" },
		"unknown engagement": func(in *RecordHTTPExchangeInput) { in.EngagementID = 1 << 40 },
	} {
		in := valid
		mutate(&in)
		if added, err := store.Record(ctx, in); err == nil || added {
			t.Errorf("%s: recorded", name)
		}
	}
	var none *HTTPExchanges
	if _, err := none.Record(ctx, valid); err == nil {
		t.Error("a nil store recorded")
	}
	if NewHTTPExchanges(nil) != nil {
		t.Error("a store without a pool")
	}
}

// seedExchange records one exchange and returns its id.
func seedExchange(t *testing.T, store *HTTPExchanges, engagementID int64, capture, host, path string, status int, execID string) int64 {
	t.Helper()
	// A digest of its own per exchange: each test has its own database.
	in := RecordHTTPExchangeInput{Document: exchangeBlob("0")}
	in.Document.SHA256 = fmt.Sprintf("%064x", len(capture)*7919+int(engagementID)+status)
	in.EngagementID, in.CaptureID, in.Method, in.Host, in.Path = engagementID, capture, "GET", host, path
	in.StartedAt, in.EvidenceSHA256, in.ExecutionID, in.ExecutionMatch = time.Now(), in.Document.SHA256, execID, ExecutionMatchSole
	if status != 0 {
		in.Status = &status
	}
	if _, err := store.Record(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	list, err := store.List(context.Background(), ListHTTPExchangesInput{EngagementID: engagementID, Limit: 500})
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range list {
		if x.CaptureID == capture {
			return x.ID
		}
	}
	t.Fatalf("exchange %s not listed", capture)
	return 0
}

// List narrows by host, path, status and run; Of and Cite keep to the
// engagement.
func TestHTTPExchangesListAndCite(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRoEFixture(t)
	eng := f.start(t, "capture-list", EngagementInProgress)
	other := f.start(t, "capture-other", EngagementInProgress)
	store := NewHTTPExchanges(f.pool)
	a := seedExchange(t, store, eng.ID, "a", "App.example.com", "/api/users", 200, "run-1")
	b := seedExchange(t, store, eng.ID, "bb", "app.example.com", "/login", 302, "run-2")
	seedExchange(t, store, eng.ID, "ccc", "api.example.com", "/api/x", 0, "")
	foreign := seedExchange(t, store, other.ID, "dddd", "app.example.com", "/", 200, "")

	for name, c := range map[string]struct {
		in   ListHTTPExchangesInput
		want int
	}{
		"all":        {ListHTTPExchangesInput{}, 3},
		"host":       {ListHTTPExchangesInput{Host: "APP.example.com"}, 2},
		"path":       {ListHTTPExchangesInput{PathPrefix: "/api/"}, 2},
		"status":     {ListHTTPExchangesInput{Status: 302}, 1},
		"run":        {ListHTTPExchangesInput{ExecutionID: "run-1"}, 1},
		"limit":      {ListHTTPExchangesInput{Limit: 1}, 1},
		"over limit": {ListHTTPExchangesInput{Limit: 10_000}, 3},
	} {
		c.in.EngagementID = eng.ID
		got, err := store.List(ctx, c.in)
		if err != nil || len(got) != c.want {
			t.Errorf("%s: %d exchanges, want %d (%v)", name, len(got), c.want, err)
		}
	}
	if got, _ := store.List(ctx, ListHTTPExchangesInput{EngagementID: eng.ID, Status: 200}); len(got) != 1 || got[0].ID != a || *got[0].Status != 200 || got[0].ExecutionID != "run-1" {
		t.Errorf("status 200 = %+v", got)
	}

	if got, err := store.Of(ctx, eng.ID, []int64{a, foreign, b}); err != nil || len(got) != 2 {
		t.Errorf("Of = %v, %v: another engagement's exchange is not this one's", got, err)
	}
	n, err := store.Cite(ctx, eng.ID, 77, []int64{a, b, foreign})
	if err != nil || n != 2 {
		t.Fatalf("cite = %d, %v", n, err)
	}
	if n, err := store.Cite(ctx, eng.ID, 77, []int64{a}); err != nil || n != 0 {
		t.Errorf("citing again = %d, %v", n, err)
	}
	var cited int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM harness.evidence_refs
		WHERE ref_table = 'vulnerabilities' AND ref_id = '77' AND basis = 'cited' AND kind = 'http_exchange'`).Scan(&cited); err != nil || cited != 2 {
		t.Errorf("cited references = %d, %v", cited, err)
	}

	if got, err := store.CitedBy(ctx, 77); err != nil || len(got) != 2 || got[0].ID != a || got[1].ID != b {
		t.Errorf("cited by the finding = %+v, %v", got, err)
	}
	if got, err := store.CitedBy(ctx, 78); err != nil || len(got) != 0 {
		t.Errorf("an uncited finding = %+v, %v", got, err)
	}

	var none *HTTPExchanges
	if _, err := none.CitedBy(ctx, 1); err == nil {
		t.Error("a nil store read citations")
	}
	if _, err := none.List(ctx, ListHTTPExchangesInput{}); err == nil {
		t.Error("a nil store listed")
	}
	if _, err := none.Of(ctx, 1, nil); err == nil {
		t.Error("a nil store looked up")
	}
	if _, err := none.Cite(ctx, 1, 1, nil); err == nil {
		t.Error("a nil store cited")
	}
}

// An exchange keeps the protocol its client spoke and a gRPC call's
// status, and lists narrow by protocol.
func TestHTTPExchangesProtocolAndGRPCStatus(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRoEFixture(t)
	eng := f.start(t, "capture-grpc", EngagementInProgress)
	store := NewHTTPExchanges(f.pool)
	record := func(capture, protocol string, grpcStatus *int) {
		t.Helper()
		in := RecordHTTPExchangeInput{Document: exchangeBlob(capture)}
		in.EngagementID, in.CaptureID, in.Method, in.Host, in.Path = eng.ID, capture, "POST", "api.example.com", "/pkg.v1.Svc/Get"
		in.StartedAt, in.EvidenceSHA256, in.Protocol, in.GRPCStatus = time.Now(), in.Document.SHA256, protocol, grpcStatus
		if _, err := store.Record(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	denied := 7
	record("e", "HTTP/2.0", &denied)
	record("f", "HTTP/1.1", nil)
	got, err := store.List(ctx, ListHTTPExchangesInput{EngagementID: eng.ID, Protocol: " HTTP/2.0 "})
	if err != nil || len(got) != 1 || got[0].Protocol != "HTTP/2.0" || got[0].GRPCStatus == nil || *got[0].GRPCStatus != 7 {
		t.Fatalf("HTTP/2 exchanges = %+v, %v", got, err)
	}
	if got, err := store.List(ctx, ListHTTPExchangesInput{EngagementID: eng.ID}); err != nil || len(got) != 2 || got[1].GRPCStatus != nil {
		t.Errorf("all = %+v, %v", got, err)
	}
}

// An exchange keeps the connection it rode on, so one HTTP/2 connection's
// streams can be grouped; an HTTP/1 exchange has none.
func TestHTTPExchangesKeepTheirConnection(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRoEFixture(t)
	eng := f.start(t, "capture-conn", EngagementInProgress)
	store := NewHTTPExchanges(f.pool)
	start := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	for i, x := range []struct{ capture, protocol, conn string }{
		{"7", "HTTP/2.0", "conn-a"}, {"8", "HTTP/2.0", "conn-a"}, {"9", "HTTP/1.1", ""},
	} {
		in := RecordHTTPExchangeInput{Document: exchangeBlob(x.capture)}
		in.EngagementID, in.CaptureID, in.Method, in.Host, in.Path = eng.ID, x.capture, "GET", "api.example.com", "/"
		in.StartedAt, in.EvidenceSHA256, in.Protocol, in.ConnID = start.Add(time.Duration(i)*time.Second), in.Document.SHA256, x.protocol, x.conn
		if _, err := store.Record(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	got, err := store.List(ctx, ListHTTPExchangesInput{EngagementID: eng.ID})
	if err != nil || len(got) != 3 {
		t.Fatalf("List = %d, %v", len(got), err)
	}
	if got[0].ConnID != "conn-a" || got[1].ConnID != "conn-a" || got[2].ConnID != "" {
		t.Errorf("connections = %q %q %q, want conn-a, conn-a and none", got[0].ConnID, got[1].ConnID, got[2].ConnID)
	}
}
