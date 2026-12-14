package opsecprofile

import (
	"context"
	"strings"

	"tester-harness/internal/governor"
)

// Posture sources, reported so operators can see why a posture is in force.
const (
	SourceDefault        = "default"
	SourceRole           = "role"
	SourceEngagement     = "engagement"
	SourceEngagementRole = "engagement role"
)

// Candidate is one posture that may apply to a call, with where it came from.
type Candidate struct {
	Posture string
	Source  string
}

// Rank orders presets by strictness (off=0 … paranoid=3); unknown names rank -1.
func Rank(name string) int {
	for i, p := range Postures() {
		if strings.EqualFold(strings.TrimSpace(name), p) {
			return i
		}
	}
	return -1
}

// Strictest picks the strictest known candidate (the first on ties), so no
// single source can loosen opsec below what another asks for. Unknown or empty
// names are ignored; with none left the result is off from SourceDefault.
func Strictest(cands ...Candidate) (Posture, string) {
	best, src, bestRank := postures[PostureOff], SourceDefault, 0
	found := false
	for _, c := range cands {
		r := Rank(c.Posture)
		if r < 0 {
			continue
		}
		if !found || r > bestRank {
			p, _ := PostureFor(c.Posture)
			best, src, bestRank, found = p, c.Source, r, true
		}
	}
	return best, src
}

type ctxRolePostureKey struct{}

// WithRolePosture binds the authenticated client role's posture name.
func WithRolePosture(ctx context.Context, name string) context.Context {
	return context.WithValue(ctx, ctxRolePostureKey{}, name)
}

// RolePostureFromContext returns the bound role posture name, or "".
func RolePostureFromContext(ctx context.Context) string {
	s, _ := ctx.Value(ctxRolePostureKey{}).(string)
	return s
}

type effective struct {
	posture Posture
	source  string
}

type ctxEffectiveKey struct{}

// Bind applies a resolved posture to a call: its pacing config for the
// governor and, when it normalizes, the User-Agent for the executor (an empty
// UA clears any earlier binding). It also records the posture and its source
// for reporting. A global HARNESS_OPSEC still supersedes both at use time.
func Bind(ctx context.Context, p Posture, source string) context.Context {
	ctx = governor.WithConfig(ctx, p.Governor)
	id, ok := IdentityFromContext(ctx)
	if !ok {
		id = RandomIdentity()
		ctx = WithIdentity(ctx, id)
	}
	ua := ""
	if p.NormalizeUA {
		ua = ConfiguredUA()
		if ua == "" {
			ua = id.UserAgent
		}
	}
	ctx = WithUserAgent(ctx, ua)
	return context.WithValue(ctx, ctxEffectiveKey{}, effective{p, source})
}

// EffectiveFromContext returns the posture Bind applied to this call.
func EffectiveFromContext(ctx context.Context) (Posture, string, bool) {
	e, ok := ctx.Value(ctxEffectiveKey{}).(effective)
	return e.posture, e.source, ok
}
