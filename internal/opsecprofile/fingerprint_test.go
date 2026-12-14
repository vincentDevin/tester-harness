package opsecprofile

import (
	"context"
	"strings"
	"testing"
)

func TestIdentityIsPerEngagementAndCarriesNoInternalID(t *testing.T) {
	seed := []byte("instance-key-id-for-tests")
	a := NewIdentity(seed, 1001)
	b := NewIdentity(seed, 1002)
	if a != NewIdentity(seed, 1001) {
		t.Error("the same seed and engagement must derive the same identity")
	}
	if a.UserAgent == "" || b.UserAgent == "" || a.ArtifactPrefix == "" || b.ArtifactPrefix == "" {
		t.Fatalf("empty identity: %+v / %+v", a, b)
	}
	if a.UserAgent == b.UserAgent || a.ArtifactPrefix == b.ArtifactPrefix {
		t.Errorf("two engagements share a footprint identity: %+v / %+v", a, b)
	}
	for _, id := range []Identity{a, b} {
		if strings.Contains(id.UserAgent, "1001") || strings.Contains(id.UserAgent, "1002") ||
			strings.Contains(id.ArtifactPrefix, "1001") || strings.Contains(id.ArtifactPrefix, "1002") {
			t.Errorf("identity leaks an internal id: %+v", id)
		}
		if strings.Contains(strings.ToLower(id.UserAgent), "tester-harness") ||
			strings.Contains(strings.ToLower(id.ArtifactPrefix), "harness") {
			t.Errorf("identity carries a fixed harness string: %+v", id)
		}
		if !ValidArtifactPrefix(id.ArtifactPrefix) {
			t.Errorf("generated prefix %q is not valid", id.ArtifactPrefix)
		}
	}
}

func TestArtifactNamingIsConfigurableAndNeverCarriesInternalIDs(t *testing.T) {
	t.Setenv(EnvArtifactPrefix, "")
	id := NewIdentity([]byte("seed"), 987654321)
	ctx := WithIdentity(context.Background(), id)
	name := ArtifactName(ctx, "Payload")
	if !strings.HasPrefix(name, id.ArtifactPrefix+"-payload-") {
		t.Errorf("ArtifactName = %q, want the per-engagement prefix", name)
	}
	if strings.Contains(name, "987654321") || strings.Contains(name, "harness") {
		t.Errorf("ArtifactName leaks an internal or fixed string: %q", name)
	}
	if again := ArtifactName(ctx, "payload"); again == name {
		t.Errorf("two artifact names collided: %q", name)
	}

	t.Setenv(EnvArtifactPrefix, "acme")
	if got := ArtifactPrefix(ctx); got != "acme" {
		t.Errorf("configured prefix = %q, want acme", got)
	}
	if got := ArtifactName(ctx, "poc"); !strings.HasPrefix(got, "acme-poc-") {
		t.Errorf("configured ArtifactName = %q", got)
	}
	t.Setenv(EnvArtifactPrefix, "bad prefix!")
	if got := ConfiguredArtifactPrefix(); got != "" {
		t.Errorf("an invalid prefix was accepted: %q", got)
	}
}

func TestIdentityForContextFallbackIsRandom(t *testing.T) {
	a := IdentityForContext(context.Background())
	b := IdentityForContext(context.Background())
	if a.UserAgent == "" || b.UserAgent == "" {
		t.Fatal("fallback identity is empty")
	}
	if a == b {
		t.Error("fallback identity is fixed, want a fresh random identity")
	}
	if _, ok := IdentityFromContext(context.Background()); ok {
		t.Error("bare context reported a bound identity")
	}
	if id, ok := IdentityFromContext(WithIdentity(context.Background(), a)); !ok || id != a {
		t.Errorf("bound identity = %+v, %v", id, ok)
	}
}
