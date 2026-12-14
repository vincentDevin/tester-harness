package opsecprofile

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
	"strings"
	"time"

	"tester-harness/internal/governor"
	"tester-harness/internal/tlsprofile"
)

// Environment variables passed down to sandboxed tools so the native probes
// apply the same per-vantage fingerprint shaping as the harness-side clients.
const (
	EnvTLSProfile       = "HARNESS_OPSEC_TLS_PROFILE"
	EnvH2Profile        = "HARNESS_OPSEC_H2_PROFILE"
	EnvHeaderOrder      = "HARNESS_OPSEC_HEADER_ORDER"
	EnvHeaderCasing     = "HARNESS_OPSEC_HEADER_CASING"
	EnvVantage          = "HARNESS_OPSEC_VANTAGE"
	HeaderCaseCanonical = "canonical"
	HeaderCaseLower     = "lower"
)

// VantageProfile is the per-vantage active footprint identity: the User-Agent,
// header order/casing, TLS and HTTP/2 fingerprint variants and pacing
// distribution for one network vantage of an engagement.
type VantageProfile struct {
	Vantage            string   `json:"vantage"`
	UserAgent          string   `json:"user_agent"`
	HeaderOrder        []string `json:"header_order"`
	HeaderCasing       string   `json:"header_casing"`
	TLSProfile         string   `json:"tls_profile"`
	H2Profile          string   `json:"h2_profile"`
	PacingDistribution string   `json:"pacing_distribution"`
	PacingScale        float64  `json:"pacing_scale"`
}

var defaultHeaderOrder = []string{
	"user-agent", "accept", "accept-language", "accept-encoding",
	"referer", "origin", "cache-control", "pragma",
}

func cleanVantage(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return "default"
	}
	return v
}

// NewVantageIdentity derives the footprint identity for vantage. The default
// vantage (empty/"default") keeps the engagement-wide identity from #183;
// another vantage gets its own User-Agent and artifact prefix so two vantage
// addresses of one engagement do not share a built-in client string.
func NewVantageIdentity(seed []byte, engagementID int64, vantage string) Identity {
	v := cleanVantage(vantage)
	if v == "default" {
		return NewIdentity(seed, engagementID)
	}
	mac := hmac.New(sha256.New, seed)
	_, _ = fmt.Fprintf(mac, "footprint:v2:%d:%s", engagementID, v)
	return identityFromDigest(mac.Sum(nil))
}

// NewVantageProfile derives every per-vantage active-stealth parameter
// deterministically from the instance seed, engagement and vantage name. No
// value carries the engagement id, target id, seed or vantage id itself.
func NewVantageProfile(seed []byte, engagementID int64, vantage string) VantageProfile {
	v := cleanVantage(vantage)
	id := NewVantageIdentity(seed, engagementID, v)
	mac := hmac.New(sha256.New, seed)
	_, _ = fmt.Fprintf(mac, "vantage:v1:%d:%s", engagementID, v)
	b := mac.Sum(nil)

	order := make([]string, len(defaultHeaderOrder))
	copy(order, defaultHeaderOrder)
	// Deterministic Fisher-Yates permutation from the derivation bytes.
	for i := len(order) - 1; i > 0; i-- {
		j := int(b[16+(len(order)-1-i)%16]) % (i + 1)
		order[i], order[j] = order[j], order[i]
	}
	tlsNames := tlsprofile.Names()
	h2Names := H2ProfileNames()
	casing := HeaderCaseCanonical
	if b[2]%2 == 1 {
		casing = HeaderCaseLower
	}
	dists := governor.Distributions()
	scale := 1.0 + float64(b[4])/255.0*0.4 // [1.0, 1.4]: never weaker than the posture
	scale = float64(int(scale*100+0.5)) / 100
	return VantageProfile{
		Vantage: v, UserAgent: id.UserAgent,
		HeaderOrder: order, HeaderCasing: casing,
		TLSProfile:         tlsNames[int(b[0])%len(tlsNames)],
		H2Profile:          h2Names[int(b[1])%len(h2Names)],
		PacingDistribution: dists[int(b[3])%len(dists)],
		PacingScale:        scale,
	}
}

// H2ProfileNames are the active HTTP/2 fingerprint variants; h2engine applies
// them from EnvH2Profile.
func H2ProfileNames() []string {
	return []string{"h2-a", "h2-b", "h2-c"}
}

type ctxVantageKey struct{}
type ctxVantageProfileKey struct{}

// WithVantage binds the vantage name onto ctx.
func WithVantage(ctx context.Context, vantage string) context.Context {
	return context.WithValue(ctx, ctxVantageKey{}, cleanVantage(vantage))
}

// VantageFromContext returns the bound vantage, or "default".
func VantageFromContext(ctx context.Context) string {
	if ctx == nil {
		return "default"
	}
	if v, ok := ctx.Value(ctxVantageKey{}).(string); ok && v != "" {
		return v
	}
	return "default"
}

// WithVantageProfile binds a resolved per-vantage profile onto ctx.
func WithVantageProfile(ctx context.Context, p VantageProfile) context.Context {
	return context.WithValue(ctx, ctxVantageProfileKey{}, p)
}

// VantageProfileFromContext returns the bound profile, if any.
func VantageProfileFromContext(ctx context.Context) (VantageProfile, bool) {
	if ctx == nil {
		return VantageProfile{}, false
	}
	p, ok := ctx.Value(ctxVantageProfileKey{}).(VantageProfile)
	return p, ok
}

// VantagePacing shapes the posture's pacing config for one vantage: the
// interval and jitter scale up (never below the posture) and the delay
// distribution is chosen by the profile so two vantages of one engagement do
// not share a regular cadence.
func VantagePacing(base governor.Config, profile VantageProfile) governor.Config {
	if !base.PacingEnabled() && base.MaxCallsPerEngagement == 0 {
		return base
	}
	scale := profile.PacingScale
	if scale < 1 {
		scale = 1
	}
	if base.MinInterval > 0 {
		base.MinInterval = scaleDuration(base.MinInterval, scale)
	}
	if base.Jitter > 0 {
		base.Jitter = scaleDuration(base.Jitter, scale)
	}
	if base.Distribution == "" && profile.PacingDistribution != "" {
		base.Distribution = profile.PacingDistribution
	}
	return base
}

func scaleDuration(d time.Duration, scale float64) time.Duration {
	scaled := time.Duration(float64(d) * scale)
	if scaled < d {
		return d
	}
	return scaled
}

// canonicalHeaderName renders canonical HTTP header casing.
func canonicalHeaderName(name string) string {
	parts := strings.Split(strings.ToLower(name), "-")
	for i, p := range parts {
		if p == "" {
			continue
		}
		parts[i] = strings.ToUpper(p[:1]) + p[1:]
	}
	return strings.Join(parts, "-")
}

// ShapeHeaderTemplate applies the profile's header casing to a header-style
// tool template such as "User-Agent: {ua}". Templates without a header name
// are returned unchanged.
func ShapeHeaderTemplate(tmpl string, profile VantageProfile) string {
	name, rest, ok := strings.Cut(tmpl, ":")
	if !ok || name == "" || strings.ContainsAny(name, " \t\"'") {
		return tmpl
	}
	switch profile.HeaderCasing {
	case HeaderCaseLower:
		name = strings.ToLower(strings.TrimSpace(name))
	case HeaderCaseCanonical:
		name = canonicalHeaderName(strings.TrimSpace(name))
	default:
		return tmpl
	}
	return name + ":" + rest
}

// ToolEnv returns the environment variables carrying the per-vantage profile
// to sandboxed native tools. It is empty when no profile is bound.
func ToolEnv(ctx context.Context) []string {
	p, ok := VantageProfileFromContext(ctx)
	if !ok {
		return nil
	}
	vantage := strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '=' || r == 0 {
			return '-'
		}
		return r
	}, p.Vantage)
	return []string{
		EnvVantage + "=" + vantage,
		EnvTLSProfile + "=" + p.TLSProfile,
		EnvH2Profile + "=" + p.H2Profile,
		EnvHeaderOrder + "=" + strings.Join(p.HeaderOrder, ","),
		EnvHeaderCasing + "=" + p.HeaderCasing,
	}
}
