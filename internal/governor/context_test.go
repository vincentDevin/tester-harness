package governor

import (
	"context"
	"testing"
	"time"

	"go.uber.org/zap"
)

// TestEffectiveConfigPrecedence pins the per-call resolution: a globally
// configured governor supersedes a context-bound posture; otherwise the context
// config applies; otherwise nothing.
func TestEffectiveConfigPrecedence(t *testing.T) {
	// Disabled global → context config wins.
	g := New(Config{}, zap.NewNop())
	ctxCfg := Config{MaxCallsPerEngagement: 3}
	if got := g.effectiveConfig(WithConfig(context.Background(), ctxCfg)); got.MaxCallsPerEngagement != 3 {
		t.Errorf("disabled global: effective = %+v, want ctx config", got)
	}
	if got := g.effectiveConfig(context.Background()); got.enabled() {
		t.Errorf("disabled global + no ctx: effective = %+v, want disabled", got)
	}

	// Enabled global supersedes any ctx config.
	gEnabled := New(Config{MaxCallsPerEngagement: 10}, zap.NewNop())
	if got := gEnabled.effectiveConfig(WithConfig(context.Background(), ctxCfg)); got.MaxCallsPerEngagement != 10 {
		t.Errorf("enabled global: effective = %+v, want global (10) to supersede ctx (3)", got)
	}
}

// TestGateUsesContextCeiling proves a per-call posture ceiling is enforced even
// when the global governor is disabled — the mechanism that lets a per-role
// posture pace a connection.
func TestGateUsesContextCeiling(t *testing.T) {
	g := New(Config{}, zap.NewNop()) // globally disabled
	ctx := WithConfig(context.Background(), Config{MaxCallsPerEngagement: 1})

	if err := g.Gate(ctx, 42, "nmap"); err != nil {
		t.Fatalf("first gated call = %v, want nil", err)
	}
	if err := g.Gate(ctx, 42, "nmap"); err == nil {
		t.Fatal("second gated call = nil, want ceiling error")
	}
	// A plain context (no posture) is never gated.
	for i := 0; i < 5; i++ {
		if err := g.Gate(context.Background(), 42, "nmap"); err != nil {
			t.Fatalf("ungated call %d = %v, want nil", i, err)
		}
	}
}

// TestGatePacingFromContext confirms context pacing actually waits (small
// interval to stay fast + Windows-clock tolerant).
func TestGatePacingFromContext(t *testing.T) {
	g := New(Config{}, zap.NewNop())
	ctx := WithConfig(context.Background(), Config{MinInterval: 50 * time.Millisecond})
	_ = g.Gate(ctx, 0, "t") // first sets lastCall
	start := time.Now()
	_ = g.Gate(ctx, 0, "t")
	if elapsed := time.Since(start); elapsed < 20*time.Millisecond {
		t.Errorf("second call waited %v, want >=20ms of pacing", elapsed)
	}
}
