package opsecprofile

import (
	"context"
	"testing"
)

func TestPostureFor(t *testing.T) {
	for _, name := range Postures() {
		if _, ok := PostureFor(name); !ok {
			t.Errorf("PostureFor(%q) not ok", name)
		}
	}
	if p, ok := PostureFor("STEALTH"); !ok || p.Name != PostureStealth {
		t.Errorf("PostureFor(STEALTH) = %+v,%v (case-insensitive expected)", p, ok)
	}
	// Unknown resolves to off with ok=false.
	if p, ok := PostureFor("bogus"); ok || p.Name != PostureOff {
		t.Errorf("PostureFor(bogus) = %+v,%v, want off,false", p, ok)
	}
	// off does not normalize UA and has no pacing; stricter presets do.
	off, _ := PostureFor(PostureOff)
	if off.NormalizeUA || off.Governor.MinInterval != 0 {
		t.Errorf("off posture = %+v, want inert", off)
	}
	stealth, _ := PostureFor(PostureStealth)
	if !stealth.NormalizeUA || stealth.Governor.MinInterval == 0 {
		t.Errorf("stealth posture = %+v, want active", stealth)
	}
}

func TestResolveGlobal(t *testing.T) {
	t.Setenv(EnvOpsec, "")
	if _, ok := ResolveGlobal(); ok {
		t.Error("ResolveGlobal with empty env = ok, want not-set")
	}
	t.Setenv(EnvOpsec, "stealth")
	if p, ok := ResolveGlobal(); !ok || p.Name != PostureStealth {
		t.Errorf("ResolveGlobal(stealth) = %+v,%v", p, ok)
	}
	// An unknown but set value still supersedes (ok=true), resolving to off.
	t.Setenv(EnvOpsec, "typo")
	if p, ok := ResolveGlobal(); !ok || p.Name != PostureOff {
		t.Errorf("ResolveGlobal(typo) = %+v,%v, want off,true", p, ok)
	}
}

func TestEffectiveUserAgentPrecedence(t *testing.T) {
	t.Setenv(EnvOpsec, "")
	t.Setenv(EnvUserAgent, "")

	// No global, no ctx → empty.
	if ua := EffectiveUserAgent(context.Background()); ua != "" {
		t.Errorf("EffectiveUserAgent(bare) = %q, want empty", ua)
	}

	// ctx posture UA applies when no global is set.
	ctx := WithUserAgent(context.Background(), "ctx-ua")
	if ua := EffectiveUserAgent(ctx); ua != "ctx-ua" {
		t.Errorf("EffectiveUserAgent(ctx) = %q, want ctx-ua", ua)
	}

	// A global normalizing posture supersedes the ctx UA.
	t.Setenv(EnvOpsec, "stealth")
	t.Setenv(EnvUserAgent, "global-ua")
	if ua := EffectiveUserAgent(ctx); ua != "global-ua" {
		t.Errorf("EffectiveUserAgent(global stealth) = %q, want global-ua (supersedes ctx)", ua)
	}

	// Without an operator override the global posture uses the per-engagement
	// identity, never a fixed built-in string.
	t.Setenv(EnvUserAgent, "")
	id := NewIdentity([]byte("seed"), 42)
	identCtx := WithIdentity(ctx, id)
	if ua := EffectiveUserAgent(identCtx); ua != id.UserAgent || ua == "" {
		t.Errorf("EffectiveUserAgent(global stealth, identity) = %q, want %q", ua, id.UserAgent)
	}

	// A global non-normalizing posture (off) supersedes ctx → no UA.
	t.Setenv(EnvOpsec, "off")
	if ua := EffectiveUserAgent(ctx); ua != "" {
		t.Errorf("EffectiveUserAgent(global off) = %q, want empty (off supersedes ctx)", ua)
	}
}

func TestConfiguredUA(t *testing.T) {
	t.Setenv(EnvUserAgent, "")
	if ConfiguredUA() != "" {
		t.Error("ConfiguredUA without override must be empty (no fixed default)")
	}
	t.Setenv(EnvUserAgent, "custom")
	if ConfiguredUA() != "custom" {
		t.Error("ConfiguredUA env override failed")
	}
}
