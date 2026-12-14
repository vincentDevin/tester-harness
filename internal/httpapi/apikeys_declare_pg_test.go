package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
)

func TestAPIKeyDeclaration(t *testing.T) {
	t.Parallel()
	f := newPGFixture(t)
	keys := pgdb.NewAPIKeys(f.pool)
	if err := keys.Insert(context.Background(), pgdb.APIKeyInsert{ID: "k1", Name: "agent-a", KeyPrefix: "th_ab", KeyHash: "h1"}); err != nil {
		t.Fatal(err)
	}
	bus := events.NewMemBusWithDrain(nil, 8, events.DrainConfig{}, zap.NewNop())
	defer bus.Close(time.Second)
	deps := f.deps
	deps.APIKeys, deps.Bus = keys, bus
	h := New(deps).Handler()

	for body, want := range map[string]int{
		`{`:                            http.StatusBadRequest,
		`{"agent_model":"m"}`:          http.StatusBadRequest,
		`{"agent_model":"m","by":" "}`: http.StatusBadRequest,
	} {
		if rec := call(h, http.MethodPatch, "/api/api-keys/k1", body); rec.Code != want {
			t.Errorf("%s = %d, want %d", body, rec.Code, want)
		}
	}
	if rec := call(h, http.MethodPatch, "/api/api-keys/nope", `{"by":"alice"}`); rec.Code != http.StatusNotFound {
		t.Errorf("unknown key = %d", rec.Code)
	}
	rec := call(h, http.MethodPatch, "/api/api-keys/k1", `{"agent_model":"model-x","prompt_version":"v3","by":"alice"}`)
	var got pgdb.APIKeyRow
	if err := json.Unmarshal(rec.Body.Bytes(), &got); rec.Code != http.StatusOK || err != nil || got.AgentModel != "model-x" {
		t.Fatalf("declare = %d %s", rec.Code, rec.Body)
	}
	evs := bus.Recent(events.Filter{Type: events.TypeClientKeyDeclared})
	if len(evs) != 1 || !evs[0].Persisted || evs[0].Payload["by"] != "alice" || evs[0].Payload["prompt_version"] != "v3" {
		t.Errorf("client_key_declared = %+v", evs)
	}
	if rec := call(New(Deps{}).Handler(), http.MethodPatch, "/api/api-keys/k1", `{"by":"alice"}`); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("without Postgres = %d", rec.Code)
	}
}
