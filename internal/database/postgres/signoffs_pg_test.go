package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestSignoffInsertGetReplay(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	ops := NewOperators(pool)
	signoffs := NewSignoffs(pool)
	ctx := context.Background()

	eng := NewEngagements(pool)
	eng.SetTargets(NewTargets(pool))
	e, err := eng.Start(ctx, Engagement{Name: "signoff", Target: "signoff.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatalf("Start engagement: %v", err)
	}
	op, err := ops.Create(ctx, "carol", "")
	if err != nil {
		t.Fatalf("Create operator: %v", err)
	}

	in := SignoffInput{
		Kind:            "roe",
		EngagementID:    &e.ID,
		Subject:         json.RawMessage(`{"roe_version":1}`),
		Statement:       []byte(`{"type":"tester-harness/signoff/v1","kind":"roe"}`),
		StatementSHA256: strings.Repeat("a", 64),
		Envelope:        json.RawMessage(`{"payloadType":"application/vnd.tester-harness.signoff+json","payload":"e30","signatures":[]}`),
		OperatorID:      op.ID,
		KeyID:           "keyid-carol-1",
		ChainHead:       "h0",
	}

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	sf, err := signoffs.Insert(ctx, tx, in)
	if err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("Insert: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if sf.ID == 0 || sf.Kind != "roe" || sf.OperatorID != op.ID {
		t.Errorf("signoff = %+v", sf)
	}

	got, err := signoffs.Get(ctx, sf.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if !bytes.Equal(got.Statement, in.Statement) {
		t.Error("the signed statement bytes did not round-trip")
	}
	if _, err := signoffs.Get(ctx, 999999); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get of an unknown signoff = %v, want ErrNotFound", err)
	}

	// A replay of the same statement is a no-op: the existing row is returned,
	// no duplicate is written.
	tx2, _ := pool.Begin(ctx)
	sf2, err := signoffs.Insert(ctx, tx2, in)
	if err != nil {
		_ = tx2.Rollback(ctx)
		t.Fatalf("replay Insert: %v", err)
	}
	_ = tx2.Commit(ctx)
	if sf2.ID != sf.ID {
		t.Errorf("replay wrote a new row %d, want the existing %d", sf2.ID, sf.ID)
	}

	list, err := signoffs.ListForEngagement(ctx, e.ID)
	if err != nil {
		t.Fatalf("ListForEngagement: %v", err)
	}
	if len(list) != 1 {
		t.Errorf("signoffs for engagement = %d, want 1 (the replay was a no-op)", len(list))
	}

	// Missing required fields are refused.
	tx3, _ := pool.Begin(ctx)
	defer func() { _ = tx3.Rollback(ctx) }()
	if _, err := signoffs.Insert(ctx, tx3, SignoffInput{Kind: ""}); err == nil {
		t.Error("an empty signoff was accepted")
	}
}
