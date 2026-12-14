package serve

import (
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

func TestInterceptStrict(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	log := zap.New(core)
	//nolint:gocritic // the padded keys are the inputs under test
	for v, want := range map[string]bool{"": false, "high-risk": false, " High-Risk ": false, "ask": true, "ASK": true, "allow": true, "deny": true} {
		if got := interceptStrict(v, log); got != want {
			t.Errorf("interceptStrict(%q) = %v, want %v", v, got, want)
		}
	}
	if n := logs.FilterMessageSnippet("INTERCEPT_FALLBACK").Len(); n != 2 {
		t.Errorf("warnings = %d, want one per unknown value (allow, deny)", n)
	}
}
