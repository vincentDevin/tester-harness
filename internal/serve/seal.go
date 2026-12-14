package serve

import (
	"context"
	"os"
	"time"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
)

// Background sealing of the activity hash-chain.
//
// The store inserts activity_events rows with hash = NULL (the drain is on the
// hot path and must not block to chain-hash). A separate job seals them: it
// reads the chain head and, in id order, writes each row's prev_hash + hash so
// VerifyChain can prove the log was not altered. Without this job running, every
// row stays unsealed and the audit view can only report "awaiting seal".
//
// SealChain reads the head from the DB, so sealing is restart-safe: a tail of
// unsealed rows left by a shutdown is sealed on the next boot. That lets the
// loop simply return on ctx cancellation without racing pool.Close().

const (
	defaultSealInterval = 5 * time.Second
	// A chain checkpoint is signed at most this often, and only when the
	// head moved.
	defaultCheckpointInterval = 10 * time.Minute
	// Seal in bounded batches so one pass never holds an unbounded transaction;
	// the drain loops until fewer than a full batch remain.
	sealBatchSize = 500
)

// chainSealer is the slice of *pgdb.ActivityEvents the seal loop needs. Keeping
// it an interface lets the loop be tested without Postgres.
type chainSealer interface {
	SealChain(ctx context.Context, limit int) (int, error)
}

// sealChainLoop seals any backlog immediately, then re-seals on each tick until
// ctx is cancelled, calling after (if set) once each pass is done. It is
// started as a background goroutine for the server's lifetime (like the reaper
// and alert dispatcher) and cancelled on Close.
func sealChainLoop(ctx context.Context, sealer chainSealer, interval time.Duration, log *zap.Logger, after func(context.Context)) {
	if sealer == nil {
		return
	}
	if interval <= 0 {
		interval = defaultSealInterval
	}
	pass := func() {
		sealDrain(ctx, sealer, log)
		if after != nil {
			after(ctx)
		}
	}
	pass()

	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			pass()
		}
	}
}

// sealDrain seals all currently-unsealed rows in bounded batches, then returns.
// A SealChain error is logged (unless ctx was cancelled, in which case the stop
// is expected) and ends the pass; the next tick retries.
func sealDrain(ctx context.Context, sealer chainSealer, log *zap.Logger) {
	for {
		n, err := sealer.SealChain(ctx, sealBatchSize)
		if err != nil {
			if ctx.Err() == nil && log != nil {
				log.Warn("activity chain seal failed", zap.Error(err))
			}
			return
		}
		if n < sealBatchSize {
			return // fewer than a full batch means the backlog is drained
		}
	}
}

// chainCheckpointer is the slice of *pgdb.ActivityEvents that writes chain
// checkpoints.
type chainCheckpointer interface {
	WriteCheckpoint(ctx context.Context, signer pgdb.InstanceSigner, every time.Duration, now time.Time) (*pgdb.ChainCheckpoint, error)
}

// checkpointer signs a checkpoint of the chain's head after a seal pass. It
// publishes nothing on the activity log: a checkpoint recorded there would
// move the head it commits to, and the log would never be idle.
type checkpointer struct {
	store  chainCheckpointer
	signer pgdb.InstanceSigner
	every  time.Duration
	log    *zap.Logger
}

func (c checkpointer) write(ctx context.Context) {
	cp, err := c.store.WriteCheckpoint(ctx, c.signer, c.every, time.Now())
	switch {
	case err != nil:
		if ctx.Err() == nil {
			c.log.Warn("chain checkpoint failed", zap.Error(err))
		}
	case cp != nil:
		c.log.Info("Signed a chain checkpoint", zap.Int64("row_id", cp.RowID), zap.String("key_id", cp.KeyID))
	}
}

const (
	// witnessBatch is how many checkpoints one pass hands to the witnesses.
	witnessBatch = 20
	// witnessRetry is how long a failed or unwitnessed delivery waits.
	witnessRetry = time.Minute
)

// checkpointOutbox is the slice of *pgdb.ActivityEvents that tracks which
// checkpoints the witnesses have.
type checkpointOutbox interface {
	UndeliveredCheckpoints(ctx context.Context, limit int) ([]pgdb.ChainCheckpoint, error)
	MarkCheckpointDelivered(ctx context.Context, id int64, at time.Time) error
}

// checkpointWitness hands each checkpoint, oldest first, to the alert targets
// that keep a copy (deliver), and marks it delivered once all of them have
// accepted it. Until one is subscribed (ready), checkpoints wait, so a witness
// added later receives the series from its start. It runs only on the seal
// loop's goroutine.
type checkpointWitness struct {
	store   checkpointOutbox
	ready   func() bool
	deliver func(pgdb.ChainCheckpoint) bool
	log     *zap.Logger
	retryAt time.Time
}

func (w *checkpointWitness) run(ctx context.Context) {
	if time.Now().Before(w.retryAt) || !w.ready() {
		return
	}
	pending, err := w.store.UndeliveredCheckpoints(ctx, witnessBatch)
	if err != nil {
		if ctx.Err() == nil {
			w.log.Warn("chain checkpoint delivery failed", zap.Error(err))
		}
		return
	}
	for _, c := range pending {
		if !w.deliver(c) {
			w.retryAt = time.Now().Add(witnessRetry)
			return
		}
		if err := w.store.MarkCheckpointDelivered(ctx, c.ID, time.Now()); err != nil {
			w.log.Warn("chain checkpoint delivery failed", zap.Int64("checkpoint_id", c.ID), zap.Error(err))
			return
		}
	}
}

// resolveCheckpointInterval reads HARNESS_CHECKPOINT_INTERVAL (a Go duration);
// an unset or unparseable value falls back to the default.
func resolveCheckpointInterval() time.Duration {
	if v := os.Getenv("HARNESS_CHECKPOINT_INTERVAL"); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			return d
		}
	}
	return defaultCheckpointInterval
}

// resolveSealInterval reads HARNESS_SEAL_INTERVAL (a Go duration, e.g. "10s");
// an unset or unparseable value falls back to the default.
func resolveSealInterval() time.Duration {
	if v := os.Getenv("HARNESS_SEAL_INTERVAL"); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			return d
		}
	}
	return defaultSealInterval
}
