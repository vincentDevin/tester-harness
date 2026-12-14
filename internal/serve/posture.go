package serve

import (
	"context"
	"strings"

	"tester-harness/internal/governor"
	"tester-harness/internal/opsecprofile"
	"tester-harness/internal/sandbox"

	"go.uber.org/zap"
)

// opsecLookup is the part of the engagements store posture resolution needs.
type opsecLookup interface {
	OpsecFor(ctx context.Context, id int64) (opsec, roleID string, err error)
}

// postureContext resolves each gated call's opsec posture: the strictest of the
// client role's (bound at auth), the engagement's own and the engagement role's.
// It applies on every transport (stdio, HTTP, gateway, sweeps, scheduled jobs)
// because it keys on the engagement the call runs under. HARNESS_OPSEC still
// supersedes it at use time. A failed lookup is logged and the remaining
// sources apply.
func postureContext(store opsecLookup, rolePostureFor func(string) string, seed string, log *zap.Logger) func(context.Context, int64) context.Context {
	return func(ctx context.Context, engagementID int64) context.Context {
		vantage := "default"
		if cfg, ok := sandbox.ConfigFromContext(ctx); ok && strings.TrimSpace(cfg.Zone) != "" {
			vantage = strings.TrimSpace(cfg.Zone)
		}
		if engagementID > 0 && seed != "" {
			key := []byte(seed)
			ctx = opsecprofile.WithIdentity(ctx, opsecprofile.NewVantageIdentity(key, engagementID, vantage))
			ctx = opsecprofile.WithVantage(ctx, vantage)
			ctx = opsecprofile.WithVantageProfile(ctx, opsecprofile.NewVantageProfile(key, engagementID, vantage))
		}
		cands := []opsecprofile.Candidate{{Posture: opsecprofile.RolePostureFromContext(ctx), Source: opsecprofile.SourceRole}}
		if engagementID > 0 && store != nil {
			opsec, roleID, err := store.OpsecFor(ctx, engagementID)
			if err != nil {
				log.Warn("opsec: engagement posture lookup failed; using the remaining sources",
					zap.Int64("engagement_id", engagementID), zap.Error(err))
			} else {
				cands = append(cands, opsecprofile.Candidate{Posture: opsec, Source: opsecprofile.SourceEngagement})
				if roleID != "" && rolePostureFor != nil {
					cands = append(cands, opsecprofile.Candidate{Posture: rolePostureFor(roleID), Source: opsecprofile.SourceEngagementRole})
				}
			}
		}
		p, src := opsecprofile.Strictest(cands...)
		ctx = opsecprofile.Bind(ctx, p, src)
		if profile, ok := opsecprofile.VantageProfileFromContext(ctx); ok {
			ctx = governor.WithConfig(ctx, opsecprofile.VantagePacing(p.Governor, profile))
		}
		return ctx
	}
}
