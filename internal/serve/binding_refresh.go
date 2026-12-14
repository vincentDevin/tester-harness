package serve

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
)

// bindingRefreshIntervalEnv is how often bound sessions re-read their
// engagement. About one second keeps signing, holds, aborts and scope changes
// live across processes without a reconnect.
const bindingRefreshIntervalEnv = "HARNESS_BINDING_REFRESH"

// defaultBindingRefresh is the refresh interval when the environment says
// nothing.
const defaultBindingRefresh = time.Second

// boundSessions is the MCP session registry the refresh updates.
type boundSessions interface {
	ListConnections() []mcp.ConnectionInfo
	RebindEngagement(engagementID int64, st sandbox.EngagementState) int
	UnbindEngagement(engagementID int64) int
}

// engagementStateSource reads the stored engagement state.
type engagementStateSource interface {
	Get(ctx context.Context, id int64) (pgdb.Engagement, error)
}

// bindingRefresh keeps every bound MCP session in step with its engagement in
// the database. The operator may sign, hold, abort or change scope through
// another process (or the console); a slow server would otherwise keep the
// state it bound at connect time.
type bindingRefresh struct {
	engagements engagementStateSource
	sessions    boundSessions
	interval    time.Duration
	log         *zap.Logger
}

// newBindingRefresh returns a refresher, or nil when the interval disables it
// or either store is missing.
func newBindingRefresh(engagements engagementStateSource, sessions boundSessions, interval time.Duration, log *zap.Logger) *bindingRefresh {
	if engagements == nil || sessions == nil || interval <= 0 {
		return nil
	}
	if log == nil {
		log = zap.NewNop()
	}
	return &bindingRefresh{engagements: engagements, sessions: sessions, interval: interval, log: log}
}

// bindingRefreshInterval resolves the refresh interval. Zero or a negative
// duration turns the refresher off.
func bindingRefreshInterval(log *zap.Logger) time.Duration {
	raw := strings.TrimSpace(os.Getenv(bindingRefreshIntervalEnv))
	if raw == "" {
		return defaultBindingRefresh
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		if log != nil {
			log.Warn("ignoring invalid binding refresh interval",
				zap.String("value", raw), zap.Duration("default", defaultBindingRefresh))
		}
		return defaultBindingRefresh
	}
	return d
}

// run refreshes once, then on every interval until ctx is cancelled.
func (b *bindingRefresh) run(ctx context.Context) {
	b.refresh(ctx)
	ticker := time.NewTicker(b.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			b.refresh(ctx)
		}
	}
}

// refresh re-reads each bound engagement once. A missing or finished
// engagement unbinds its sessions; a transient read failure changes nothing,
// so a database blip never widens or drops a binding by accident.
func (b *bindingRefresh) refresh(ctx context.Context) {
	for _, id := range b.boundIDs() {
		rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		eng, err := b.engagements.Get(rctx, id)
		cancel()
		switch {
		case errors.Is(err, pgdb.ErrNotFound):
			b.unbind(id, "engagement no longer exists")
		case err != nil:
			b.log.Warn("Binding refresh could not read an engagement; keeping the current binding",
				zap.Int64("engagement_id", id), zap.Error(err))
		case eng.FinishedAt != nil:
			b.unbind(id, "engagement is finished")
		default:
			st := eng.BindState()
			if raw := eng.Scope; len(raw) > 0 && string(raw) != "null" {
				if err := json.Unmarshal(raw, &st.Scope); err != nil {
					b.log.Warn("Engagement scope does not parse; refreshing without it",
						zap.Int64("engagement_id", id), zap.Error(err))
				}
			}
			if n := b.sessions.RebindEngagement(id, st); n > 0 {
				b.log.Debug("Refreshed bound sessions", zap.Int64("engagement_id", id), zap.Int("sessions", n))
			}
		}
	}
}

// boundIDs returns the distinct engagement ids with at least one bound session.
func (b *bindingRefresh) boundIDs() []int64 {
	seen := make(map[int64]struct{})
	ids := make([]int64, 0, 4)
	for _, c := range b.sessions.ListConnections() {
		if c.EngagementID <= 0 {
			continue
		}
		if _, ok := seen[c.EngagementID]; ok {
			continue
		}
		seen[c.EngagementID] = struct{}{}
		ids = append(ids, c.EngagementID)
	}
	return ids
}

func (b *bindingRefresh) unbind(id int64, why string) {
	if n := b.sessions.UnbindEngagement(id); n > 0 {
		b.log.Info(fmt.Sprintf("Unbound %d session(s): %s", n, why), zap.Int64("engagement_id", id))
	}
}
