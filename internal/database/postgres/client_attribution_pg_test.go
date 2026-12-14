package postgres

import (
	"context"
	"errors"
	"testing"

	"tester-harness/internal/events"
)

func TestSessionsRecordTheirClientKey(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	keys, sessions := NewAPIKeys(pool), NewMCPSessions(pool)
	ctx := context.Background()
	if err := keys.Insert(ctx, APIKeyInsert{ID: "k1", Name: "agent-a", KeyPrefix: "th_ab", KeyHash: "h1"}); err != nil {
		t.Fatal(err)
	}
	for _, in := range []MCPSessionInsert{
		{ID: "c1", Transport: "streamable-http", APIKeyID: "k1"},
		{ID: "c2", Transport: "streamable-http"},
		// A reconnect report without the key keeps the one recorded.
		{ID: "c1", Transport: "streamable-http", ClientName: "agent"},
	} {
		if err := sessions.Insert(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := sessions.List(ctx, false, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, r := range rows {
		got[r.ID] = r.APIKeyID
	}
	if got["c1"] != "k1" || got["c2"] != "" {
		t.Errorf("session keys = %v", got)
	}
}

func TestDeclareAPIKey(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	keys := NewAPIKeys(pool)
	ctx := context.Background()
	if err := keys.Insert(ctx, APIKeyInsert{ID: "k1", Name: "agent-a", KeyPrefix: "th_ab", KeyHash: "h1"}); err != nil {
		t.Fatal(err)
	}
	audit := func(k APIKeyRow) []events.ActivityEvent {
		return []events.ActivityEvent{{Type: events.TypeClientKeyDeclared, Source: events.SourceOperator, Title: k.AgentModel}}
	}
	got, err := keys.Declare(ctx, "k1", APIKeyDeclaration{AgentModel: " model-x ", PromptVersion: "v3", Audit: audit})
	if err != nil || got.AgentModel != "model-x" || got.PromptVersion != "v3" || len(got.Audited) != 1 || !got.Audited[0].Persisted {
		t.Fatalf("declared = %+v, %v", got, err)
	}
	list, _ := keys.List(ctx)
	if len(list) != 1 || list[0].AgentModel != "model-x" {
		t.Errorf("listed = %+v", list)
	}

	// The declaration and its record go together.
	refuse := func(APIKeyRow) []events.ActivityEvent { return unwritable() }
	if _, err := keys.Declare(ctx, "k1", APIKeyDeclaration{AgentModel: "model-y", Audit: refuse}); err == nil {
		t.Fatal("declared without a record")
	}
	if list, _ := keys.List(ctx); list[0].AgentModel != "model-x" {
		t.Errorf("a refused declaration changed the key: %+v", list[0])
	}

	if ok, err := keys.Revoke(ctx, "k1"); !ok || err != nil {
		t.Fatal("revoke", err)
	}
	if _, err := keys.Declare(ctx, "k1", APIKeyDeclaration{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("declaring a revoked key = %v", err)
	}
	var nilKeys *APIKeys
	if _, err := nilKeys.Declare(ctx, "k1", APIKeyDeclaration{}); err == nil {
		t.Error("nil store declared")
	}
}
