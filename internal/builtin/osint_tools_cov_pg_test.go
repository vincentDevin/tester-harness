package builtin

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/mcp"
	"tester-harness/internal/osint"
)

// Not parallel: it swaps the default HTTP transport and sets environment variables.
func TestOSINTToolsRecordProviderHealth(t *testing.T) {
	pool := covAPool(t)
	ctx := context.Background()
	srv := mcp.NewServer(zap.NewNop())
	registerOSINTToolsWith(srv, osint.NewSecrets(), pgdb.NewBackendHealthStore(pool), &http.Client{}, zap.NewNop())
	t.Setenv("SHODAN_API_KEY", "test-key")

	state := func() (okSet, errSet bool, code *int, msg *string) {
		t.Helper()
		row := pool.QueryRow(ctx, `SELECT last_success_at IS NOT NULL, last_error_at IS NOT NULL, last_error_code, last_error_msg
			FROM harness.backend_health WHERE backend = $1`, osint.ProviderShodan)
		if err := row.Scan(&okSet, &errSet, &code, &msg); err != nil {
			t.Fatalf("read health: %v", err)
		}
		return
	}

	osintToolsTransport(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusPaymentRequired) })
	covACall(t, srv, ctx, "shodan_search", map[string]any{"query": "port:22"})
	if okSet, errSet, code, _ := state(); okSet || !errSet || code == nil || *code != http.StatusPaymentRequired {
		t.Errorf("after HTTP 402: success %v, error %v, code %v", okSet, errSet, code)
	}

	osintToolsTransport(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"matches":[]}`)) })
	covACall(t, srv, ctx, "shodan_search", map[string]any{"query": "port:22"})
	if okSet, errSet, _, _ := state(); !okSet || errSet {
		t.Errorf("after success: success %v, error %v; a success must clear the error", okSet, errSet)
	}

	prev := http.DefaultTransport
	http.DefaultTransport = osintToolsRT(func(*http.Request) (*http.Response, error) { return nil, errors.New("connection refused") })
	t.Cleanup(func() { http.DefaultTransport = prev })
	covACall(t, srv, ctx, "shodan_search", map[string]any{"query": "port:22"})
	if _, errSet, code, msg := state(); !errSet || code == nil || *code != 0 || msg == nil {
		t.Errorf("after transport error: error %v, code %v, msg %v", errSet, code, msg)
	}
}
