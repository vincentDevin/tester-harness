package alerting

import (
	"fmt"
	"slices"
	"strings"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
)

// KindChainCheckpoint carries each signed chain checkpoint to the targets that
// ask for it by name. A copy held outside the harness is what lets someone who
// does not trust the instance detect a later rewrite of its audit log.
const KindChainCheckpoint = "chain_checkpoint"

// CheckpointAlert is the alert carrying checkpoint c. Its envelope verifies
// against the instance key GET /api/instance publishes.
func CheckpointAlert(c pgdb.ChainCheckpoint) Alert {
	id := fmt.Sprintf("chain-checkpoint-%d", c.ID)
	return Alert{
		Kind:     KindChainCheckpoint,
		Severity: "info",
		Title:    fmt.Sprintf("Audit log checkpoint #%d", c.ID),
		Summary:  fmt.Sprintf("The audit log's head is row %d with %d rows sealed, signed by instance key %s.", c.RowID, c.SealedRows, c.KeyID),
		Event: events.ActivityEvent{
			ID: id, Type: KindChainCheckpoint, Source: events.SourceSystem, CreatedAt: c.CreatedAt,
			Title: fmt.Sprintf("checkpoint #%d", c.ID),
			Payload: map[string]any{
				"checkpoint_id": c.ID, "row_id": c.RowID, "head_hash": c.HeadHash,
				"sealed_rows": c.SealedRows, "key_id": c.KeyID, "envelope": c.Envelope,
			},
		},
		idempotencyKey: id,
	}
}

// subscribers are the enabled targets that list kind by name.
func (d *Dispatcher) subscribers(kind string) []pgdb.AlertWebhook {
	d.mu.RLock()
	defer d.mu.RUnlock()
	var out []pgdb.AlertWebhook
	for _, h := range d.webhooks {
		if slices.Contains(h.EventTypes, kind) {
			out = append(out, h)
		}
	}
	return out
}

// Subscribed reports whether an enabled target lists kind by name.
func (d *Dispatcher) Subscribed(kind string) bool { return len(d.subscribers(kind)) > 0 }

// DeliverCheckpoint sends checkpoint c to every enabled target subscribed to
// chain_checkpoint, and reports whether there is one and every one accepted
// it. A target that receives it again tells the copies apart by its id.
func (d *Dispatcher) DeliverCheckpoint(c pgdb.ChainCheckpoint) bool {
	targets := d.subscribers(KindChainCheckpoint)
	if len(targets) == 0 {
		return false
	}
	al := CheckpointAlert(c)
	ok := true
	for _, h := range targets {
		if strings.HasPrefix(d.deliver(h, al), "error") {
			ok = false
		}
	}
	return ok
}
