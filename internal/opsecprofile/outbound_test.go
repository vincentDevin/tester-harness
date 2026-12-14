package opsecprofile

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestNormalizedUAsArePerEngagement(t *testing.T) {
	t.Setenv(EnvOpsec, "")
	t.Setenv(EnvUserAgent, "")
	p, _ := PostureFor(PostureNormal)
	seed := []byte("instance-key")
	a := Bind(WithIdentity(context.Background(), NewIdentity(seed, 123456)), p, SourceEngagement)
	b := Bind(WithIdentity(context.Background(), NewIdentity(seed, 654321)), p, SourceEngagement)
	uaA, uaB := EffectiveUserAgent(a), EffectiveUserAgent(b)
	if uaA == "" || uaB == "" || uaA == uaB {
		t.Fatalf("normalized UAs do not differ per engagement: %q vs %q", uaA, uaB)
	}
	if strings.Contains(uaA, "tester-harness") || strings.Contains(uaB, "tester-harness") {
		t.Errorf("UA carries a fixed harness string: %q / %q", uaA, uaB)
	}
}

// No shipped tool may hard-code a fixed harness User-Agent; scripts that can
// set one take --user-agent so the executor can inject the per-engagement
// identity when the posture normalizes it.
func TestNoToolHardCodesAHarnessUserAgent(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", "tools", "*.yaml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no tool definitions found: %v", err)
	}
	fixedUA := regexp.MustCompile(`(?i)["']?user[- ]agent["']?\s*[:=]\s*["']tester-harness`)
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if fixedUA.Match(raw) {
			t.Errorf("%s hard-codes a fixed tester-harness User-Agent", filepath.Base(f))
		}
	}
}

// Acceptance for the outbound footprint: an internal engagement id, target id
// and deconfliction salt never appear in a UA, artifact name or temp path, and
// two engagements do not share a built-in client string or naming prefix.
func TestNoInternalIDOrSaltAppearsInOutboundArtifacts(t *testing.T) {
	t.Setenv(EnvOpsec, "")
	t.Setenv(EnvUserAgent, "")
	t.Setenv(EnvArtifactPrefix, "")
	const (
		engagementID = "987654321"
		targetID     = "11111111-2222-3333-4444-555555555555"
		salt         = "SALT-deadbeef-cafebabe"
	)
	seed := []byte("instance-key-id")
	idA := NewIdentity(seed, 987654321)
	idB := NewIdentity(seed, 123456789)
	ctxA := WithIdentity(context.Background(), idA)
	p, _ := PostureFor(PostureNormal)
	boundA := Bind(ctxA, p, SourceEngagement)
	artifacts := []string{
		idA.UserAgent, idA.ArtifactPrefix, idB.UserAgent, idB.ArtifactPrefix,
		EffectiveUserAgent(boundA), ArtifactName(ctxA, "payload"), ArtifactName(ctxA, "poc"),
	}
	for _, a := range artifacts {
		if a == "" {
			t.Fatal("empty outbound artifact identifier")
		}
		for _, secret := range []string{engagementID, targetID, salt, "harness", "norma/0.4"} {
			if strings.Contains(strings.ToLower(a), strings.ToLower(secret)) {
				t.Errorf("outbound artifact %q contains %q", a, secret)
			}
		}
	}
	if idA.UserAgent == idB.UserAgent || idA.ArtifactPrefix == idB.ArtifactPrefix {
		t.Error("two engagements share a built-in UA or naming prefix")
	}
}
