package opsecprofile

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"regexp"
	"strings"
)

// EnvArtifactPrefix lets the operator choose the naming prefix for artifacts
// the harness creates. When unset, each engagement gets its own random prefix.
const EnvArtifactPrefix = "HARNESS_ARTIFACT_PREFIX"

// Identity is the per-engagement footprint identity. The harness derives one
// value per engagement (from the instance key and engagement id) so two
// engagements never share a built-in client string or an artifact prefix. The
// User-Agent is what a normalizing posture injects into tools; ArtifactPrefix
// names temporary artifacts the harness creates.
type Identity struct {
	UserAgent      string `json:"user_agent"`
	ArtifactPrefix string `json:"artifact_prefix"`
}

// NewIdentity derives a stable identity for engagementID from seed. The seed
// is the instance key id, so the identity is stable across restarts and unique
// across instances and engagements; it carries no internal id itself.
func NewIdentity(seed []byte, engagementID int64) Identity {
	mac := hmac.New(sha256.New, seed)
	_, _ = fmt.Fprintf(mac, "footprint:v1:%d", engagementID)
	return identityFromDigest(mac.Sum(nil))
}

// RandomIdentity returns a fresh identity for a call with no engagement bound.
func RandomIdentity() Identity {
	var b [32]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read never fails
	return identityFromDigest(b[:])
}

func identityFromDigest(b []byte) Identity {
	platforms := []string{
		"Windows NT 10.0; Win64; x64",
		"Macintosh; Intel Mac OS X 10_15_7",
		"X11; Linux x86_64",
	}
	major := 120 + int(b[0])%25
	build := 6000 + int(binary.BigEndian.Uint16(b[1:3]))%2000
	patch := int(binary.BigEndian.Uint16(b[3:5])) % 250
	platform := platforms[int(b[5])%len(platforms)]
	ua := fmt.Sprintf("Mozilla/5.0 (%s) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/%d.0.%d.%d Safari/537.36",
		platform, major, build, patch)
	prefix := "a" + hex.EncodeToString(b[8:14])
	return Identity{UserAgent: ua, ArtifactPrefix: prefix}
}

type ctxIdentityKey struct{}

// WithIdentity binds a footprint identity onto ctx.
func WithIdentity(ctx context.Context, id Identity) context.Context {
	return context.WithValue(ctx, ctxIdentityKey{}, id)
}

// IdentityFromContext returns the bound identity, if any.
func IdentityFromContext(ctx context.Context) (Identity, bool) {
	if ctx == nil {
		return Identity{}, false
	}
	id, ok := ctx.Value(ctxIdentityKey{}).(Identity)
	return id, ok
}

// IdentityForContext returns the bound identity, or a random one when the call
// has none (e.g. a call with no engagement bound). It never returns a fixed
// built-in value.
func IdentityForContext(ctx context.Context) Identity {
	if id, ok := IdentityFromContext(ctx); ok {
		return id
	}
	return RandomIdentity()
}

var artifactPrefixRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$`)

// ValidArtifactPrefix reports whether p is safe as an artifact-name prefix.
func ValidArtifactPrefix(p string) bool { return artifactPrefixRE.MatchString(p) }

// ConfiguredArtifactPrefix is the operator's HARNESS_ARTIFACT_PREFIX, or ""
// when unset or invalid.
func ConfiguredArtifactPrefix() string {
	p := strings.TrimSpace(os.Getenv(EnvArtifactPrefix))
	if p == "" || !ValidArtifactPrefix(p) {
		return ""
	}
	return p
}

// ArtifactPrefix returns the prefix for artifacts this call creates: the
// operator's configured prefix, else the per-engagement identity's prefix.
func ArtifactPrefix(ctx context.Context) string {
	if p := ConfiguredArtifactPrefix(); p != "" {
		return p
	}
	return IdentityForContext(ctx).ArtifactPrefix
}

// ArtifactName names a temporary artifact this call creates. It carries only
// the configurable/per-engagement prefix, the kind and random bytes — never an
// engagement id, target id, correlation salt or planner id.
func ArtifactName(ctx context.Context, kind string) string {
	clean := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' {
			return r
		}
		return '-'
	}, strings.ToLower(strings.TrimSpace(kind)))
	if clean == "" {
		clean = "artifact"
	}
	var b [6]byte
	_, _ = rand.Read(b[:])
	return ArtifactPrefix(ctx) + "-" + clean + "-" + hex.EncodeToString(b[:])
}
