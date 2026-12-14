package opsecprofile

// posture.go — active opsec posture. Where opsecprofile.Signal (opsecprofile.go)
// *describes* the footprint, a Posture *reduces* it: it composes the two active
// controls B2 ships — governor pacing (answers the scan-rhythm signal) and
// User-Agent normalization (answers the web-tool-user-agent signal, the single
// easiest tell). Postures are named presets so operators pick one without
// hand-tuning milliseconds.

import (
	"context"
	"os"
	"strings"
	"time"

	"tester-harness/internal/governor"
)

// Posture preset names.
const (
	PostureOff      = "off"
	PostureNormal   = "normal"
	PostureStealth  = "stealth"
	PostureParanoid = "paranoid"
)

// EnvOpsec is the global posture override; when set it supersedes any
// per-engagement/role posture (the "super-serious opsec" hard override).
const EnvOpsec = "HARNESS_OPSEC"

// EnvUserAgent overrides the per-engagement User-Agent with a value the
// operator chose. Unset, the injected UA comes from the engagement's footprint
// identity (never a fixed built-in string).
const EnvUserAgent = "HARNESS_OPSEC_USER_AGENT"

// Posture is a named composition of the active opsec controls.
type Posture struct {
	Name        string          `json:"name"`
	Label       string          `json:"label"`
	Governor    governor.Config `json:"-"`
	NormalizeUA bool            `json:"normalize_user_agent"`
}

var postures = map[string]Posture{
	PostureOff: {
		Name:  PostureOff,
		Label: "off — no pacing, no UA normalization (default)",
	},
	PostureNormal: {
		Name:        PostureNormal,
		Label:       "normal — light pacing + UA normalization",
		Governor:    governor.Config{MinInterval: 1 * time.Second, Jitter: 500 * time.Millisecond},
		NormalizeUA: true,
	},
	PostureStealth: {
		Name:        PostureStealth,
		Label:       "stealth — slow pacing, heavy jitter, UA normalization",
		Governor:    governor.Config{MinInterval: 5 * time.Second, Jitter: 3 * time.Second},
		NormalizeUA: true,
	},
	PostureParanoid: {
		Name:        PostureParanoid,
		Label:       "paranoid — very slow pacing + per-engagement call ceiling + UA normalization",
		Governor:    governor.Config{MinInterval: 15 * time.Second, Jitter: 10 * time.Second, MaxCallsPerEngagement: 500},
		NormalizeUA: true,
	},
}

// PostureFor resolves a preset by name (case-insensitive). The bool is false for
// an unknown name; callers that want a safe fallback use the returned off Posture.
func PostureFor(name string) (Posture, bool) {
	p, ok := postures[strings.ToLower(strings.TrimSpace(name))]
	if !ok {
		return postures[PostureOff], false
	}
	return p, true
}

// Postures lists the preset names in increasing strictness.
func Postures() []string {
	return []string{PostureOff, PostureNormal, PostureStealth, PostureParanoid}
}

// ResolveGlobal returns the global posture from HARNESS_OPSEC. The bool is true
// whenever the env var is set (even to an unknown value, which resolves to off)
// so a global setting always supersedes a per-role posture.
func ResolveGlobal() (Posture, bool) {
	name := strings.TrimSpace(os.Getenv(EnvOpsec))
	if name == "" {
		return postures[PostureOff], false
	}
	p, _ := PostureFor(name) // unknown → off, but still "set" (supersedes)
	return p, true
}

// ConfiguredUA is the operator's explicit User-Agent override, or "".
func ConfiguredUA() string {
	return strings.TrimSpace(os.Getenv(EnvUserAgent))
}

// ctxUAKey carries the resolved User-Agent to inject for a connection whose
// posture normalizes it. Empty / absent means "do not inject".
type ctxUAKey struct{}

// WithUserAgent binds the User-Agent to inject onto the context.
func WithUserAgent(ctx context.Context, ua string) context.Context {
	return context.WithValue(ctx, ctxUAKey{}, ua)
}

// UAFromContext returns the context-bound User-Agent, or "".
func UAFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if ua, ok := ctx.Value(ctxUAKey{}).(string); ok {
		return ua
	}
	return ""
}

// EffectiveUserAgent resolves the User-Agent to inject for a call: the global
// HARNESS_OPSEC posture supersedes the context-bound (per-role) one. The
// operator's explicit override wins; otherwise the per-engagement identity's
// UA is used, never a fixed built-in client string.
func EffectiveUserAgent(ctx context.Context) string {
	if gp, ok := ResolveGlobal(); ok {
		if gp.NormalizeUA {
			return configuredOrIdentityUA(ctx)
		}
		return "" // a global posture that does not normalize supersedes the role
	}
	return UAFromContext(ctx)
}

func configuredOrIdentityUA(ctx context.Context) string {
	if ua := ConfiguredUA(); ua != "" {
		return ua
	}
	return IdentityForContext(ctx).UserAgent
}
