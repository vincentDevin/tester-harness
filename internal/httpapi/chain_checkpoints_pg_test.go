package httpapi

import (
	"context"
	"crypto/ed25519"
	"path/filepath"
	"testing"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/instancekey"
)

// A signed checkpoint shows where the instance key's series starts and in the
// audit verification beside the operator anchors.
func TestCheckpointsInInstanceAndAudit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newPGFixture(t)
	key, _, err := instancekey.Load(filepath.Join(t.TempDir(), "instance-key"))
	if err != nil {
		t.Fatal(err)
	}
	acts := f.deps.Activity
	acts.SetInstanceKey(key.Public)
	f.deps.InstanceKey = key.Public
	h := New(f.deps).Handler()

	type instanceView struct {
		KeyID       string `json:"key_id"`
		SeriesStart *struct {
			CheckpointID int64 `json:"checkpoint_id"`
			RowID        int64 `json:"row_id"`
		} `json:"series_start"`
	}
	if got := mustOK[instanceView](t, h, "/api/instance"); got.KeyID != key.ID || got.SeriesStart != nil {
		t.Fatalf("before any checkpoint = %+v", got)
	}

	if err := acts.InsertBatch(ctx, []pgdb.ActivityEventInsert{{EventType: events.TypeToolCall, Source: events.SourceAgent, Status: "completed", CreatedAt: time.Now()}}); err != nil {
		t.Fatal(err)
	}
	if _, err := acts.SealChain(ctx, 0); err != nil {
		t.Fatal(err)
	}
	cp, err := acts.WriteCheckpoint(ctx, key, 0, time.Now())
	if err != nil || cp == nil {
		t.Fatalf("WriteCheckpoint = %+v, %v", cp, err)
	}
	if got := mustOK[instanceView](t, h, "/api/instance"); got.SeriesStart == nil || got.SeriesStart.CheckpointID != cp.ID || got.SeriesStart.RowID != cp.RowID {
		t.Errorf("series start = %+v", got.SeriesStart)
	}

	type auditCheckpoints struct {
		Intact      bool                        `json:"intact"`
		Checkpoints *pgdb.ChainCheckpointStatus `json:"checkpoints"`
		Anchors     *pgdb.AnchorStatus          `json:"anchors"`
	}
	audit := mustOK[auditCheckpoints](t, h, "/api/audit/verify")
	if !audit.Intact || audit.Checkpoints == nil || audit.Checkpoints.Count != 1 || audit.Checkpoints.Signature != pgdb.ChainCheckpointValid || audit.Anchors == nil {
		t.Errorf("audit = %+v (checkpoints %+v, anchors %+v)", audit, audit.Checkpoints, audit.Anchors)
	}

	f.deps.InstanceKey = ed25519.PublicKey{}
	if rec := get(New(f.deps).Handler(), "/api/instance"); rec.Code != 503 {
		t.Errorf("without a key: %d", rec.Code)
	}
}

func TestInstanceWithAnUnreadableSeries(t *testing.T) {
	t.Parallel()
	f := newPGFixture(t)
	key, _, err := instancekey.Load(filepath.Join(t.TempDir(), "instance-key"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(context.Background(), `INSERT INTO harness.chain_checkpoints (row_id, head_hash, sealed_rows, key_id, created_at, envelope)
		VALUES (1, 'x', 1, $1, now(), '[]')`, key.ID); err != nil {
		t.Fatal(err)
	}
	f.deps.InstanceKey = key.Public
	if rec := get(New(f.deps).Handler(), "/api/instance"); rec.Code != 500 {
		t.Errorf("an unreadable series start: %d %s", rec.Code, rec.Body)
	}
}
