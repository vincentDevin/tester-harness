package builtin

import (
	"strings"
	"testing"
	"time"

	pgdb "tester-harness/internal/database/postgres"
)

func TestExchangeIDs(t *testing.T) {
	t.Parallel()
	if ids, err := exchangeIDs(nil); err != nil || ids != nil {
		t.Errorf("none = %v, %v", ids, err)
	}
	if ids, err := exchangeIDs([]any{3.0, 1.0, 3.0}); err != nil || len(ids) != 2 || ids[0] != 3 || ids[1] != 1 {
		t.Errorf("ids = %v, %v", ids, err)
	}
	many := make([]any, maxCitedExchanges+1)
	for i := range many {
		many[i] = float64(i + 1)
	}
	for name, raw := range map[string]any{
		"not a list": "7", "zero": []any{0.0}, "a fraction": []any{1.5}, "a string": []any{"7"}, "too many": many,
	} {
		if _, err := exchangeIDs(raw); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
}

func TestExchangeLine(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	status, denied, odd := 200, 7, 99
	for want, x := range map[string]pgdb.HTTPExchange{
		"#5  03:04:05  POST app.example.com/pkg.v1.Svc/Get  200  HTTP/2  grpc-status 7 (PERMISSION_DENIED)  3 ms": {ID: 5, StartedAt: at,
			Method: "POST", Host: "app.example.com", Path: "/pkg.v1.Svc/Get", Status: &status, Protocol: "HTTP/2.0", GRPCStatus: &denied, DurationMS: 3},
		"#6  03:04:05  POST app.example.com/a.B/C  200  grpc-status 99  1 ms": {ID: 6, StartedAt: at,
			Method: "POST", Host: "app.example.com", Path: "/a.B/C", Status: &status, Protocol: "HTTP/1.1", GRPCStatus: &odd, DurationMS: 1},
		"#1  03:04:05  GET app.example.com/login  200  12 ms  run r1": {ID: 1, StartedAt: at, Method: "GET", Host: "app.example.com",
			Path: "/login", Status: &status, DurationMS: 12, ExecutionID: "r1", ExecutionMatch: pgdb.ExecutionMatchSole},
		"#2  03:04:05  POST app.example.com/  no response  5 ms  run r2 (calls overlapped)  error: reset": {ID: 2, StartedAt: at, Method: "POST",
			Host: "app.example.com", Path: "/", DurationMS: 5, ExecutionID: "r2", ExecutionMatch: pgdb.ExecutionMatchOverlap, Error: "reset"},
		"#3  03:04:05  app.example.com  tunnelled, not intercepted": {ID: 3, StartedAt: at, Host: "app.example.com", Tunnelled: true},
		"#4  03:04:05  app.example.com  error: refused":             {ID: 4, StartedAt: at, Host: "app.example.com", Error: "refused"},
	} {
		if got := exchangeLine(x); got != want {
			t.Errorf("line =\n %q\nwant\n %q", got, want)
		}
	}
	if !strings.HasPrefix(exchangeLine(pgdb.HTTPExchange{ID: 9, StartedAt: at, Host: "h"}), "#9") {
		t.Error("a line starts with the id to cite")
	}
}
