package builtin

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"tester-harness/internal/attest"
	"tester-harness/internal/beacontest"
	"tester-harness/internal/capability"
	"tester-harness/internal/mcp"
)

// unusedCapabilityBackend satisfies capability.Backend for registration tests.
type unusedCapabilityBackend struct{}

func (unusedCapabilityBackend) Stage(context.Context, capability.Manifest, string) (capability.Revision, error) {
	return capability.Revision{}, errors.New("unused")
}
func (unusedCapabilityBackend) Get(context.Context, int64) (capability.Revision, error) {
	return capability.Revision{}, errors.New("unused")
}
func (unusedCapabilityBackend) List(context.Context, capability.ListFilter) ([]capability.Revision, error) {
	return nil, errors.New("unused")
}
func (unusedCapabilityBackend) Active(context.Context) ([]capability.Revision, error) {
	return nil, errors.New("unused")
}
func (unusedCapabilityBackend) PrepareAdoption(context.Context, int64, string, string, string, time.Time) (capability.Prepared, error) {
	return capability.Prepared{}, errors.New("unused")
}
func (unusedCapabilityBackend) Activate(context.Context, int64, attest.Envelope) (capability.Revision, error) {
	return capability.Revision{}, errors.New("unused")
}
func (unusedCapabilityBackend) Reject(context.Context, int64, string, string) (capability.Revision, error) {
	return capability.Revision{}, errors.New("unused")
}
func (unusedCapabilityBackend) RestoreAfterFailed(context.Context, int64, string, string) (capability.Revision, error) {
	return capability.Revision{}, errors.New("unused")
}
func (unusedCapabilityBackend) Rollback(context.Context, int64, string, string) (capability.Revision, error) {
	return capability.Revision{}, errors.New("unused")
}

// Every builtin argument that references an engagement or something it owns
// must be covered by the session target pin, or a pinned session could reach
// another target. serve runs the same check at startup.
func TestTargetPinCoversEveryEngagementReference(t *testing.T) {
	srv := mcp.NewServer(zap.NewNop())
	capSvc := capability.NewService(unusedCapabilityBackend{}, capability.NewRegistry(nil), nil)
	RegisterAll(RegisterDeps{Server: srv, Logger: zap.NewNop(), Capabilities: capSvc})
	// Tools RegisterAll registers only with Postgres and evidence wired.
	registerGenerateDetectionTool(srv, nil, nil, nil, nil, nil)
	registerBeaconTools(beaconDeps{server: srv, engine: beacontest.New(nil, nil, zap.NewNop()), logger: zap.NewNop()})

	// Guard against a vacuous pass: the builtins must actually be registered.
	for _, name := range []string{mcp.ToolGetEngagement, mcp.ToolScheduleCreate, toolRunExploit, "generate_detection", "beacon_test_teardown", mcp.ToolStageCapabilityRevision} {
		if _, _, err := srv.CallTool(context.Background(), name, map[string]interface{}{}); err != nil && strings.Contains(err.Error(), "not found") {
			t.Fatalf("builtin %s did not register with nil deps: %v", name, err)
		}
	}
	if gaps := srv.UncoveredEngagementRefs(); len(gaps) > 0 {
		t.Errorf("engagement references not covered by the session target pin (internal/mcp/target_pin.go): %v", gaps)
	}
}
