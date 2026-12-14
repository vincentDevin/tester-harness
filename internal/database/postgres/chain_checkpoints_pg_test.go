package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tester-harness/internal/attest"
	"tester-harness/internal/instancekey"
)

func testInstanceKey(t *testing.T) *instancekey.Key {
	t.Helper()
	key, _, err := instancekey.Load(filepath.Join(t.TempDir(), "instance-key"))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func sealAll(t *testing.T, store *ActivityEvents) {
	t.Helper()
	if _, err := store.SealChain(context.Background(), 0); err != nil {
		t.Fatalf("SealChain: %v", err)
	}
}

// Checkpoints are written while the head moves, at most every interval, and
// not at all while the log is idle; each links to the one before it.
func TestChainCheckpointSeries(t *testing.T) {
	t.Parallel()
	store := NewActivityEvents(newTestPool(t))
	key := testInstanceKey(t)
	store.SetInstanceKey(key.Public)
	ctx := context.Background()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	write := func(every time.Duration, at time.Time) *ChainCheckpoint {
		t.Helper()
		c, err := store.WriteCheckpoint(ctx, key, every, at)
		if err != nil {
			t.Fatalf("WriteCheckpoint: %v", err)
		}
		return c
	}

	if c := write(0, now); c != nil {
		t.Fatalf("a checkpoint of an empty chain: %+v", c)
	}
	seedActivity(t, store, 5)
	sealAll(t, store)
	first := write(time.Hour, now)
	if first == nil || first.SealedRows != 5 || first.KeyID != key.ID {
		t.Fatalf("first checkpoint = %+v", first)
	}
	sub, err := verifiedSubject(first.Envelope, key.Public)
	if err != nil || sub.RowID != first.RowID || sub.HeadHash != first.HeadHash || sub.Previous != "" || sub.CreatedAt != "2026-01-02T03:04:05Z" {
		t.Fatalf("first subject = %+v, %v", sub, err)
	}
	if c := write(0, now.Add(time.Minute)); c != nil {
		t.Errorf("a checkpoint while idle: %+v", c)
	}

	seedActivity(t, store, 3)
	sealAll(t, store)
	if c := write(time.Hour, now.Add(time.Minute)); c != nil {
		t.Errorf("a checkpoint before the interval passed: %+v", c)
	}
	second := write(time.Hour, now.Add(2*time.Hour))
	if second == nil || second.SealedRows != 8 {
		t.Fatalf("second checkpoint = %+v", second)
	}
	payload, _ := base64.StdEncoding.DecodeString(first.Envelope.Payload)
	sum := sha256.Sum256(payload)
	if sub, err := verifiedSubject(second.Envelope, key.Public); err != nil || sub.Previous != hex.EncodeToString(sum[:]) {
		t.Errorf("second links to %q, %v; want the first statement's hash", sub.Previous, err)
	}

	v, err := store.VerifyChain(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if cp := v.Checkpoints; !v.Intact || cp == nil || cp.Count != 2 || cp.LatestRowID != second.RowID || cp.Signature != ChainCheckpointValid || cp.Covered != 8 {
		t.Fatalf("verification = %+v, checkpoints %+v", v, v.Checkpoints)
	}
	start, ok, err := store.CheckpointSeriesStart(ctx, key.ID)
	if err != nil || !ok || start.ID != first.ID {
		t.Errorf("series start = %+v, %v, %v", start, ok, err)
	}
	if _, ok, err := store.CheckpointSeriesStart(ctx, "another key"); ok || err != nil {
		t.Errorf("series start of an unknown key = %v, %v", ok, err)
	}
}

// Removing or rewriting rows a checkpoint covers is a break, even where the
// chain itself still verifies; so is a checkpoint whose signature does not.
func TestChainCheckpointDetectsTamper(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	key := testInstanceKey(t)
	for name, c := range map[string]struct {
		tamper string
		reason string
	}{
		"the covered tail removed": {
			tamper: `DELETE FROM harness.activity_events WHERE id >= (SELECT max(id) - 1 FROM harness.activity_events)`,
			reason: "were removed",
		},
		"covered rows rewritten and resealed": {
			tamper: `UPDATE harness.activity_events SET title = 'rewritten', prev_hash = NULL, hash = NULL, leaf_hash = NULL, chain_version = NULL
				WHERE id >= (SELECT max(id) - 2 FROM harness.activity_events)`,
			reason: "was changed",
		},
		"the checkpoint's signature replaced": {
			tamper: `UPDATE harness.chain_checkpoints SET envelope = jsonb_set(envelope, '{signatures,0,sig}', '"AAAA"')`,
			reason: "does not verify",
		},
		"the checkpoint's head rewritten in its statement": {
			tamper: `UPDATE harness.chain_checkpoints SET envelope = jsonb_set(envelope, '{payload}', to_jsonb(encode(convert_to('{}', 'UTF8'), 'base64')))`,
			reason: "does not verify",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			pool := newTestPool(t)
			store := NewActivityEvents(pool)
			store.SetInstanceKey(key.Public)
			seedActivity(t, store, 6)
			sealAll(t, store)
			cp, err := store.WriteCheckpoint(ctx, key, 0, time.Now())
			if err != nil || cp == nil {
				t.Fatalf("WriteCheckpoint = %+v, %v", cp, err)
			}
			if _, err := pool.Exec(ctx, c.tamper); err != nil {
				t.Fatal(err)
			}
			sealAll(t, store)
			v, err := store.VerifyChain(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if v.Intact || v.Break == nil || v.Break.RowID != cp.RowID || !strings.Contains(v.Break.Reason, c.reason) {
				t.Errorf("verification = %+v, break %+v; want a break at row %d that %s", v, v.Break, cp.RowID, c.reason)
			}
		})
	}
}

// A checkpoint signed by another key than this instance's is reported, not
// checked and not a break; an earlier break in the chain is the one reported.
func TestChainCheckpointOtherKeyAndEarlierBreak(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool := newTestPool(t)
	store := NewActivityEvents(pool)
	key, other := testInstanceKey(t), testInstanceKey(t)
	store.SetInstanceKey(other.Public)
	seedActivity(t, store, 4)
	sealAll(t, store)
	cp, err := store.WriteCheckpoint(ctx, key, 0, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	v, err := store.VerifyChain(ctx)
	if err != nil || !v.Intact || v.Checkpoints.Signature != ChainCheckpointOtherKey || v.Checkpoints.KeyID != key.ID {
		t.Fatalf("verification = %+v, %+v, %v", v, v.Checkpoints, err)
	}

	if _, err := pool.Exec(ctx, `UPDATE harness.activity_events SET title = 'x' WHERE id = (SELECT min(id) FROM harness.activity_events)`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM harness.activity_events WHERE id = $1`, cp.RowID); err != nil {
		t.Fatal(err)
	}
	v, err = store.VerifyChain(ctx)
	if err != nil || v.Intact || v.Break == nil || v.Break.RowID == cp.RowID {
		t.Errorf("verification = %+v, break %+v, %v; want the earlier chain break", v, v.Break, err)
	}
}

type failingSigner struct{}

func (failingSigner) Sign(string, any, time.Time) (attest.Envelope, error) {
	return attest.Envelope{}, errors.New("no key")
}

func TestWriteCheckpointRefusals(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool := newTestPool(t)
	store := NewActivityEvents(pool)
	seedActivity(t, store, 2)
	sealAll(t, store)
	if _, err := store.WriteCheckpoint(ctx, failingSigner{}, 0, time.Now()); err == nil || !strings.Contains(err.Error(), "no key") {
		t.Errorf("a failed signature = %v", err)
	}
	if c, err := store.WriteCheckpoint(ctx, nil, 0, time.Now()); c != nil || err != nil {
		t.Errorf("without a signer = %+v, %v", c, err)
	}
	var none *ActivityEvents
	if c, err := none.WriteCheckpoint(ctx, testInstanceKey(t), 0, time.Now()); c != nil || err != nil {
		t.Errorf("nil store = %+v, %v", c, err)
	}
	if _, ok, err := none.CheckpointSeriesStart(ctx, "k"); ok || err != nil {
		t.Errorf("nil store series start = %v, %v", ok, err)
	}

	// A signer that returns no signature leaves the key unnamed.
	unsigned, err := store.WriteCheckpoint(ctx, unsignedSigner{}, 0, time.Now())
	if err != nil || unsigned == nil || unsigned.KeyID != "" {
		t.Fatalf("an unsigned checkpoint = %+v, %v", unsigned, err)
	}
	seedActivity(t, store, 1)
	sealAll(t, store)
	if _, err := store.WriteCheckpoint(ctx, testInstanceKey(t), 0, time.Now()); err == nil || !strings.Contains(err.Error(), "decode payload") {
		t.Errorf("extended a checkpoint whose statement is unreadable: %v", err)
	}

	// An envelope that is not one is reported, not skipped.
	if _, err := pool.Exec(ctx, `INSERT INTO harness.chain_checkpoints (row_id, head_hash, sealed_rows, key_id, created_at, envelope)
		VALUES (1, 'x', 1, 'k', now(), '[]')`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.VerifyChain(ctx); err == nil || !strings.Contains(err.Error(), "decode envelope") {
		t.Errorf("an unreadable checkpoint = %v", err)
	}
	if _, err := store.WriteCheckpoint(ctx, testInstanceKey(t), 0, time.Now()); err == nil {
		t.Error("extended an unreadable checkpoint")
	}
	if _, _, err := store.CheckpointSeriesStart(ctx, "k"); err == nil {
		t.Error("an unreadable series start was not reported")
	}
}

type unsignedSigner struct{}

func (unsignedSigner) Sign(string, any, time.Time) (attest.Envelope, error) {
	return attest.Envelope{PayloadType: attest.InstancePayloadType, Payload: "%"}, nil
}

// A checkpoint the instance key did sign, over a subject that is not a
// checkpoint's, does not verify.
func TestChainCheckpointWithAForeignSubject(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool := newTestPool(t)
	store := NewActivityEvents(pool)
	key := testInstanceKey(t)
	store.SetInstanceKey(key.Public)
	seedActivity(t, store, 2)
	sealAll(t, store)
	env, err := key.Sign(attest.KindChainCheckpoint, "not a checkpoint", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(env)
	if _, err := pool.Exec(ctx, `INSERT INTO harness.chain_checkpoints (row_id, head_hash, sealed_rows, key_id, created_at, envelope)
		SELECT max(id), 'x', 2, $1, now(), $2 FROM harness.activity_events`, key.ID, raw); err != nil {
		t.Fatal(err)
	}
	v, err := store.VerifyChain(ctx)
	if err != nil || v.Break == nil || !strings.Contains(v.Break.Reason, "decode the checkpoint subject") || v.Checkpoints.Signature != ChainCheckpointInvalid {
		t.Errorf("verification = %+v, break %+v, %v", v, v.Break, err)
	}
}

func TestChainCheckpointSubjectIsWhatIsSigned(t *testing.T) {
	t.Parallel()
	key := testInstanceKey(t)
	env, err := key.Sign(attest.KindChainCheckpoint, ChainCheckpointSubject{RowID: 3, HeadHash: "h"}, time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	stmt, err := attest.VerifyInstance(env, key.Public, attest.KindChainCheckpoint)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(stmt.Subject, &got); err != nil || len(got) != 5 || got["previous_checkpoint_hash"] != "" {
		t.Errorf("subject = %s, %v", stmt.Subject, err)
	}
}

// Undelivered checkpoints come oldest first; a delivered one is marked once
// and is not offered again.
func TestCheckpointOutbox(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewActivityEvents(newTestPool(t))
	key := testInstanceKey(t)
	var ids []int64
	for range 3 {
		seedActivity(t, store, 1)
		sealAll(t, store)
		c, err := store.WriteCheckpoint(ctx, key, 0, time.Now())
		if err != nil || c == nil {
			t.Fatalf("WriteCheckpoint = %+v, %v", c, err)
		}
		ids = append(ids, c.ID)
	}
	pending, err := store.UndeliveredCheckpoints(ctx, 2)
	if err != nil || len(pending) != 2 || pending[0].ID != ids[0] || pending[1].ID != ids[1] || pending[0].DeliveredAt != nil {
		t.Fatalf("undelivered = %+v, %v", pending, err)
	}
	if err := store.MarkCheckpointDelivered(ctx, ids[0], time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := store.MarkCheckpointDelivered(ctx, ids[0], time.Now()); !errors.Is(err, ErrNotFound) {
		t.Errorf("marking twice = %v, want ErrNotFound", err)
	}
	pending, err = store.UndeliveredCheckpoints(ctx, 10)
	if err != nil || len(pending) != 2 || pending[0].ID != ids[1] {
		t.Errorf("undelivered after one delivery = %+v, %v", pending, err)
	}
	var none *ActivityEvents
	if out, err := none.UndeliveredCheckpoints(ctx, 1); out != nil || err != nil {
		t.Errorf("nil store = %v, %v", out, err)
	}
}
