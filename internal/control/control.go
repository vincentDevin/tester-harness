// Package control is the operator's brake on a running engagement: hold it,
// release the hold, or abort it. Each takes effect on every session bound to
// the engagement at once and lands in the audit log. None of it is reachable
// from an agent tool.
package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"go.uber.org/zap"

	"tester-harness/internal/artifactledger"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/sandbox"
)

// Sessions updates the sessions bound to an engagement.
type Sessions interface {
	RebindEngagement(engagementID int64, st sandbox.EngagementState) int
	UnbindEngagement(engagementID int64) int
}

// Controller applies the operator's hold, release and abort.
type Controller struct {
	engagements *pgdb.Engagements
	sessions    Sessions
	// recycle rebuilds the engagement's sandbox, stopping the tools running
	// in it; release tears it down. Either may be nil.
	recycle, release func(ctx context.Context, engagementID int64)
	// onStop is told when the operator stops what is running (a hold with
	// stop_running, or an abort), to measure how long it keeps running.
	onStop func(engagementID int64)
	// closeout tears down the engagement's created artifacts before release.
	closeout func(ctx context.Context, engagementID int64) (artifactledger.Report, error)
	bus      events.Bus
	log      *zap.Logger
}

// OnStop sets fn to be told when the operator stops what an engagement is
// running. Call it before the Controller is used.
func (c *Controller) OnStop(fn func(engagementID int64)) {
	if c != nil {
		c.onStop = fn
	}
}

// SetCloseout sets the created-artifact close-out run when an engagement is
// aborted. Call it before the Controller is used.
func (c *Controller) SetCloseout(fn func(ctx context.Context, engagementID int64) (artifactledger.Report, error)) {
	if c != nil {
		c.closeout = fn
	}
}

func (c *Controller) stopped(engagementID int64) {
	if c.onStop != nil {
		c.onStop(engagementID)
	}
}

// New returns a Controller, or nil without an engagements store or sessions.
func New(engagements *pgdb.Engagements, sessions Sessions, recycle, release func(context.Context, int64), bus events.Bus, log *zap.Logger) *Controller {
	if engagements == nil || sessions == nil {
		return nil
	}
	if log == nil {
		log = zap.NewNop()
	}
	return &Controller{engagements: engagements, sessions: sessions, recycle: recycle, release: release, bus: bus, log: log}
}

// ErrUnavailable is returned when no Controller is configured.
var ErrUnavailable = errors.New("holding and aborting engagements needs Postgres")

// Hold puts the engagement on hold. Nothing new that reaches the target
// starts; with stopRunning the engagement's sandbox is rebuilt, which stops
// the tools running in it too.
func (c *Controller) Hold(ctx context.Context, id int64, reason, by string, stopRunning bool) (pgdb.Engagement, error) {
	if c == nil {
		return pgdb.Engagement{}, ErrUnavailable
	}
	eng, err := c.engagements.Hold(ctx, id, reason, actor(by), func(eng pgdb.Engagement) []events.ActivityEvent {
		return record(eng, events.TypeEngagementHeld, fmt.Sprintf("Engagement %d held by %s", id, eng.HeldBy), map[string]any{
			events.PayloadReason: eng.HoldReason, "held_by": eng.HeldBy, "stop_running": stopRunning,
		})
	})
	if err != nil {
		return pgdb.Engagement{}, err
	}
	c.publish(eng)
	sessions := c.rebind(eng)
	if stopRunning {
		c.stopped(id)
		if c.recycle != nil {
			c.recycle(ctx, id)
		}
	}
	c.log.Info("Engagement held", zap.Int64("engagement_id", id), zap.String("by", eng.HeldBy),
		zap.Bool("stop_running", stopRunning), zap.Int("sessions", sessions))
	return eng, nil
}

// Release lifts the hold.
func (c *Controller) Release(ctx context.Context, id int64, by string) (pgdb.Engagement, error) {
	if c == nil {
		return pgdb.Engagement{}, ErrUnavailable
	}
	by = actor(by)
	eng, err := c.engagements.Release(ctx, id, func(eng pgdb.Engagement) []events.ActivityEvent {
		return record(eng, events.TypeEngagementReleased, fmt.Sprintf("Engagement %d released by %s", id, by), map[string]any{"released_by": by})
	})
	if err != nil {
		return pgdb.Engagement{}, err
	}
	c.publish(eng)
	sessions := c.rebind(eng)
	c.log.Info("Engagement released", zap.Int64("engagement_id", id), zap.String("by", by), zap.Int("sessions", sessions))
	return eng, nil
}

// Abort ends the engagement as aborted: its sessions lose their binding and
// its sandbox is released, stopping anything still running.
func (c *Controller) Abort(ctx context.Context, id int64, reason, by string) (pgdb.Engagement, error) {
	if c == nil {
		return pgdb.Engagement{}, ErrUnavailable
	}
	by = actor(by)
	eng, ledger, err := c.engagements.Abort(ctx, id, reason, by, func(eng pgdb.Engagement) []events.ActivityEvent {
		payload := map[string]any{events.PayloadStatus: eng.Status, events.PayloadReason: reason, "aborted_by": by}
		if eng.FinishedAt != nil {
			payload["finished_at"] = *eng.FinishedAt
		}
		return record(eng, events.TypeEngagementFinished, fmt.Sprintf("Engagement %d aborted by %s", id, by), payload)
	})
	if err != nil {
		return pgdb.Engagement{}, err
	}
	c.publish(eng)
	// Symmetric with finish_engagement: announce the outcome ledger so the
	// learning loop picks the aborted engagement up too.
	if ledger.EngagementID != 0 && c.bus != nil {
		c.bus.Publish(events.ActivityEvent{
			Type:         events.TypeEngagementOutcome,
			Source:       events.SourceOperator,
			Status:       events.StatusCompleted,
			EngagementID: eng.ID,
			TargetID:     eng.TargetIDString(),
			Title:        eng.Name,
			Payload: map[string]any{
				"tool_calls":       ledger.Cost.ToolCalls,
				"tool_duration_ms": ledger.Cost.ToolDurationMS,
				"computed_at":      ledger.ComputedAt,
			},
		})
	}
	if c.closeout != nil {
		if report, cerr := c.closeout(ctx, id); cerr != nil {
			c.log.Warn("Artifact close-out failed after abort", zap.Int64("engagement_id", id), zap.Error(cerr))
		} else {
			c.log.Info("Artifact close-out after abort",
				zap.Int64("engagement_id", id), zap.Int("torn_down", report.TornDown), zap.Int("outstanding", report.Outstanding))
		}
	}
	sessions := c.sessions.UnbindEngagement(id)
	c.stopped(id)
	if c.release != nil {
		c.release(ctx, id)
	}
	c.log.Warn("Engagement aborted by the operator", zap.Int64("engagement_id", id), zap.String("by", by), zap.Int("sessions", sessions))
	return eng, nil
}

// Refresh gives an open engagement's sessions its stored state again, after
// something it runs under changed: its authorization, or that
// authorization's scope. It reports how many sessions were rebound.
func (c *Controller) Refresh(ctx context.Context, id int64) (int, error) {
	if c == nil {
		return 0, nil
	}
	eng, err := c.engagements.Get(ctx, id)
	if err != nil || eng.FinishedAt != nil {
		return 0, err
	}
	return c.rebind(eng), nil
}

// RefreshAuthorization refreshes every open engagement under the authorization.
func (c *Controller) RefreshAuthorization(ctx context.Context, authorizationID int64) (int, error) {
	if c == nil {
		return 0, nil
	}
	ids, err := c.engagements.OpenUnderAuthorization(ctx, authorizationID)
	if err != nil {
		return 0, err
	}
	total := 0
	for _, id := range ids {
		n, err := c.Refresh(ctx, id)
		if err != nil {
			return total, err
		}
		total += n
	}
	return total, nil
}

// rebind gives the engagement's sessions its current state.
func (c *Controller) rebind(eng pgdb.Engagement) int {
	st := eng.BindState()
	if raw := eng.Scope; len(raw) > 0 && string(raw) != "null" {
		if err := json.Unmarshal(raw, &st.Scope); err != nil {
			// A stored scope that does not parse binds no scope; the gate then
			// allows nothing that needs one. The hold itself still applies.
			c.log.Warn("Engagement scope does not parse; rebinding without it", zap.Int64("engagement_id", eng.ID), zap.Error(err))
		}
	}
	return c.sessions.RebindEngagement(eng.ID, st)
}

// record is an operator's act on an engagement, written in the act's
// transaction.
func record(eng pgdb.Engagement, typ, title string, payload map[string]any) []events.ActivityEvent {
	return []events.ActivityEvent{{
		Type: typ, Source: events.SourceOperator, Status: events.StatusCompleted,
		EngagementID: eng.ID, TargetID: eng.TargetIDString(), Title: title, Payload: payload,
	}}
}

// publish fans out the records written with an act.
func (c *Controller) publish(eng pgdb.Engagement) {
	if c.bus == nil {
		return
	}
	for _, ev := range eng.Audited {
		c.bus.Publish(ev)
	}
}

// actor is who acted, "operator" when unnamed: stopping never waits on a name.
func actor(by string) string {
	if by == "" {
		return "operator"
	}
	return by
}
