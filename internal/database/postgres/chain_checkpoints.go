package postgres

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"tester-harness/internal/attest"
)

// ChainCheckpoint is a signed commitment to the activity chain's head.
type ChainCheckpoint struct {
	ID         int64           `json:"id"`
	RowID      int64           `json:"row_id"`
	HeadHash   string          `json:"head_hash"`
	SealedRows int64           `json:"sealed_rows"`
	KeyID      string          `json:"key_id"`
	CreatedAt  time.Time       `json:"created_at"`
	Envelope   attest.Envelope `json:"envelope"`
	// DeliveredAt is when every alert target keeping a copy accepted it.
	DeliveredAt *time.Time `json:"delivered_at,omitempty"`
}

// ChainCheckpointSubject is what a chain checkpoint statement commits to.
type ChainCheckpointSubject struct {
	RowID      int64  `json:"row_id"`
	HeadHash   string `json:"head_hash"`
	SealedRows int64  `json:"sealed_rows"`
	CreatedAt  string `json:"created_at"`
	// Previous is the SHA-256 of the previous checkpoint's signed statement,
	// so the checkpoints form a series; empty for the first.
	Previous string `json:"previous_checkpoint_hash"`
}

// InstanceSigner signs statements as the harness instance.
type InstanceSigner interface {
	Sign(kind string, subject any, at time.Time) (attest.Envelope, error)
}

// SetInstanceKey sets the public key chain checkpoints verify against.
func (s *ActivityEvents) SetInstanceKey(pub ed25519.PublicKey) { s.instanceKey = pub }

const chainCheckpointColumns = `id, row_id, head_hash, sealed_rows, key_id, created_at, envelope, delivered_at`

func scanChainCheckpoint(row pgx.Row) (ChainCheckpoint, error) {
	var c ChainCheckpoint
	var env json.RawMessage
	if err := row.Scan(&c.ID, &c.RowID, &c.HeadHash, &c.SealedRows, &c.KeyID, &c.CreatedAt, &env, &c.DeliveredAt); err != nil {
		return ChainCheckpoint{}, err
	}
	if err := json.Unmarshal(env, &c.Envelope); err != nil {
		return ChainCheckpoint{}, fmt.Errorf("chain checkpoint %d: decode envelope: %w", c.ID, err)
	}
	return c, nil
}

// latestChainCheckpoint returns the newest checkpoint; ok is false when there is
// none.
func latestChainCheckpoint(ctx context.Context, q rowQuerier) (c ChainCheckpoint, ok bool, err error) {
	c, err = scanChainCheckpoint(q.QueryRow(ctx, `SELECT `+chainCheckpointColumns+`
		FROM harness.chain_checkpoints ORDER BY id DESC LIMIT 1`))
	if errors.Is(err, pgx.ErrNoRows) {
		return ChainCheckpoint{}, false, nil
	}
	if err != nil {
		return ChainCheckpoint{}, false, fmt.Errorf("read the latest chain checkpoint: %w", err)
	}
	return c, true, nil
}

// statementHash is the SHA-256 of the checkpoint's signed statement.
func (c ChainCheckpoint) statementHash() (string, error) {
	payload, err := base64.StdEncoding.DecodeString(c.Envelope.Payload)
	if err != nil {
		return "", fmt.Errorf("chain checkpoint %d: decode payload: %w", c.ID, err)
	}
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:]), nil
}

// WriteCheckpoint signs a checkpoint of the chain's head with signer, if the
// head moved since the latest checkpoint and at least every has passed since
// it was written, and returns it; nil means there was nothing to do. It runs
// under the chain's ordering lock, so two writers never both extend the same
// checkpoint.
func (s *ActivityEvents) WriteCheckpoint(ctx context.Context, signer InstanceSigner, every time.Duration, now time.Time) (*ChainCheckpoint, error) {
	if s == nil || signer == nil {
		return nil, nil
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("chain checkpoint: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lockActivityChain(ctx, tx); err != nil {
		return nil, fmt.Errorf("chain checkpoint: %w", err)
	}
	head, err := newestChainAnchor(ctx, tx)
	if err != nil {
		return nil, err
	}
	prev, hasPrev, err := latestChainCheckpoint(ctx, tx)
	if err != nil {
		return nil, err
	}
	if head.RowID == 0 || hasPrev && (prev.RowID == head.RowID || now.Sub(prev.CreatedAt) < every) {
		return nil, nil
	}

	sub := ChainCheckpointSubject{RowID: head.RowID, HeadHash: head.Hash}
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM harness.activity_events
		WHERE hash IS NOT NULL AND id <= $1`, head.RowID).Scan(&sub.SealedRows); err != nil {
		return nil, fmt.Errorf("chain checkpoint: count sealed rows: %w", err)
	}
	if hasPrev {
		if sub.Previous, err = prev.statementHash(); err != nil {
			return nil, err
		}
	}
	at := now.UTC().Truncate(time.Microsecond)
	sub.CreatedAt = at.Format(time.RFC3339Nano)
	env, err := signer.Sign(attest.KindChainCheckpoint, sub, at)
	if err != nil {
		return nil, fmt.Errorf("chain checkpoint: sign: %w", err)
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return nil, fmt.Errorf("chain checkpoint: encode envelope: %w", err)
	}
	c, err := scanChainCheckpoint(tx.QueryRow(ctx, `INSERT INTO harness.chain_checkpoints
		(row_id, head_hash, sealed_rows, key_id, created_at, envelope) VALUES ($1, $2, $3, $4, $5, $6)
		RETURNING `+chainCheckpointColumns, sub.RowID, sub.HeadHash, sub.SealedRows, signerOf(env), at, raw))
	if err != nil {
		return nil, fmt.Errorf("chain checkpoint: insert: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("chain checkpoint: commit: %w", err)
	}
	return &c, nil
}

// signerOf is the key id of an envelope's first signature.
func signerOf(env attest.Envelope) string {
	if len(env.Signatures) == 0 {
		return ""
	}
	return env.Signatures[0].KeyID
}

// Checkpoint signature states, as verification reports them.
const (
	ChainCheckpointValid    = "valid"
	ChainCheckpointInvalid  = "invalid"
	ChainCheckpointOtherKey = "other_key"
)

// ChainCheckpointStatus is what verification found of the chain checkpoints.
type ChainCheckpointStatus struct {
	Count       int64  `json:"count"`
	LatestID    int64  `json:"latest_id,omitempty"`
	LatestRowID int64  `json:"latest_row_id,omitempty"`
	KeyID       string `json:"key_id,omitempty"`
	// Signature is how the latest checkpoint's signature checked: valid,
	// invalid, or other_key when another key than this instance's signed it,
	// which this instance cannot check.
	Signature string `json:"signature,omitempty"`
	// Covered counts the sealed rows at or before the latest checkpoint's row.
	Covered int64 `json:"covered"`
}

// checkChainCheckpoint checks the latest checkpoint: its signature, and that the
// row it names still holds the hash it signed. It returns the break a failure
// is, if any.
func (s *ActivityEvents) checkChainCheckpoint(ctx context.Context) (*ChainCheckpointStatus, *ChainBreak, error) {
	st := &ChainCheckpointStatus{}
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM harness.chain_checkpoints`).Scan(&st.Count); err != nil {
		return nil, nil, fmt.Errorf("verify chain: count checkpoints: %w", err)
	}
	c, ok, err := latestChainCheckpoint(ctx, s.pool)
	if err != nil || !ok {
		return st, nil, err
	}
	st.LatestID, st.KeyID = c.ID, signerOf(c.Envelope)
	rowID, want := c.RowID, c.HeadHash
	if len(s.instanceKey) == 0 || st.KeyID != attest.KeyID(s.instanceKey) {
		st.Signature = ChainCheckpointOtherKey
	} else {
		sub, err := verifiedSubject(c.Envelope, s.instanceKey)
		if err != nil {
			st.Signature, st.LatestRowID = ChainCheckpointInvalid, c.RowID
			return st, &ChainBreak{RowID: c.RowID, Reason: "the latest chain checkpoint does not verify: " + err.Error()}, nil
		}
		st.Signature = ChainCheckpointValid
		rowID, want = sub.RowID, sub.HeadHash
	}
	st.LatestRowID = rowID
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM harness.activity_events
		WHERE hash IS NOT NULL AND id <= $1`, rowID).Scan(&st.Covered); err != nil {
		return nil, nil, fmt.Errorf("verify chain: count covered rows: %w", err)
	}
	hash, err := sealedRowHash(ctx, s.pool, rowID)
	switch {
	case errors.Is(err, ErrNotFound):
		return st, &ChainBreak{RowID: rowID, Reason: "rows covered by a signed checkpoint were removed", Expected: want}, nil
	case err != nil:
		return nil, nil, err
	case hash != want:
		return st, &ChainBreak{RowID: rowID, Reason: "a row covered by a signed checkpoint was changed", Expected: want, Actual: hash}, nil
	}
	return st, nil, nil
}

// verifiedSubject verifies a checkpoint envelope against pub and returns what
// it commits to.
func verifiedSubject(env attest.Envelope, pub ed25519.PublicKey) (ChainCheckpointSubject, error) {
	stmt, err := attest.VerifyInstance(env, pub, attest.KindChainCheckpoint)
	if err != nil {
		return ChainCheckpointSubject{}, err
	}
	var sub ChainCheckpointSubject
	if err := json.Unmarshal(stmt.Subject, &sub); err != nil {
		return ChainCheckpointSubject{}, fmt.Errorf("decode the checkpoint subject: %w", err)
	}
	return sub, nil
}

// CheckpointSeriesStart is the first checkpoint keyID signed: where the series
// under that key starts. ok is false when it has signed none.
func (s *ActivityEvents) CheckpointSeriesStart(ctx context.Context, keyID string) (c ChainCheckpoint, ok bool, err error) {
	if s == nil {
		return ChainCheckpoint{}, false, nil
	}
	c, err = scanChainCheckpoint(s.pool.QueryRow(ctx, `SELECT `+chainCheckpointColumns+`
		FROM harness.chain_checkpoints WHERE key_id = $1 ORDER BY id LIMIT 1`, keyID))
	if errors.Is(err, pgx.ErrNoRows) {
		return ChainCheckpoint{}, false, nil
	}
	if err != nil {
		return ChainCheckpoint{}, false, fmt.Errorf("read the checkpoint series of key %s: %w", keyID, err)
	}
	return c, true, nil
}

// UndeliveredCheckpoints returns up to limit checkpoints no alert target has
// taken yet, oldest first.
func (s *ActivityEvents) UndeliveredCheckpoints(ctx context.Context, limit int) ([]ChainCheckpoint, error) {
	if s == nil {
		return nil, nil
	}
	return collect(ctx, s.pool, "list undelivered checkpoints", scanChainCheckpoint, `SELECT `+chainCheckpointColumns+`
		FROM harness.chain_checkpoints WHERE delivered_at IS NULL ORDER BY id LIMIT $1`, limit)
}

// MarkCheckpointDelivered records that checkpoint id was delivered at at.
func (s *ActivityEvents) MarkCheckpointDelivered(ctx context.Context, id int64, at time.Time) error {
	tag, err := s.pool.Exec(ctx, `UPDATE harness.chain_checkpoints SET delivered_at = $2
		WHERE id = $1 AND delivered_at IS NULL`, id, at)
	if err != nil {
		return fmt.Errorf("mark checkpoint %d delivered: %w", id, err)
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("checkpoint %d: %w or already delivered", id, ErrNotFound)
	}
	return nil
}
