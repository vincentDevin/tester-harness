package builtin

import (
	"testing"

	"go.uber.org/zap"
)

// TestScenarioWiringLogger pins the default and explicit logger.
func TestScenarioWiringLogger(t *testing.T) {
	t.Parallel()
	if got := (ScenarioWiring{}).logger(); got == nil {
		t.Error("nil logger did not default")
	}
	explicit := zap.NewNop()
	if got := (ScenarioWiring{Logger: explicit}).logger(); got != explicit {
		t.Error("explicit logger was replaced")
	}
}
