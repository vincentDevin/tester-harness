package builtin

import (
	"context"
	"testing"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/detection"
	"tester-harness/internal/events"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"

	"go.uber.org/zap"
)

func TestEvaluatedSourceNilDependencies(t *testing.T) {
	var src evaluatedSource
	if got := src.Name(); got != detection.SourceEvaluated {
		t.Fatalf("Name() = %q, want %q", got, detection.SourceEvaluated)
	}
	ans, err := src.Query(context.Background(), detection.Query{})
	if err != nil || ans.Status != detection.QueryUnreachable {
		t.Fatalf("Query() = %+v, %v; want an unreachable answer", ans, err)
	}
}

func TestFindingPriorityHelpersIgnoreNilInputs(t *testing.T) {
	bus := events.NewMemBusWithDrain(nil, 8, events.DrainConfig{}, zap.NewNop())
	recomputeFindingPriority(context.Background(), nil, bus, zap.NewNop(), 1, 2)
	publishFindingPriorityChanged(context.Background(), nil, 1, pgdb.PriorityChange{})
	if got := bus.Recent(events.Filter{}); len(got) != 0 {
		t.Errorf("nil-input priority helpers published %d events", len(got))
	}
}

func TestBeaconListenerAllowlist(t *testing.T) {
	t.Setenv("HARNESS_BEACON_LISTENER_HOSTS", " OAST.Example.com , , second.example.com ")
	allow := beaconListenerAllowlist()
	if len(allow) != 2 || !allow["oast.example.com"] || !allow["second.example.com"] {
		t.Fatalf("allowlist = %v", allow)
	}
	if err := listenerPermitted(nil, "http://anything.example.com"); err != nil {
		t.Errorf("empty allow-list refused listener: %v", err)
	}
	if err := listenerPermitted(allow, "http://oast.example.com:8080/cb"); err != nil {
		t.Errorf("allow-listed listener refused: %v", err)
	}
	if err := listenerPermitted(allow, "http://evil.example.com/cb"); err == nil {
		t.Error("listener outside the allow-list was accepted")
	}
	if err := listenerPermitted(allow, "http://[::1"); err == nil {
		t.Error("malformed listener URL was accepted")
	}
}

func TestCoverageFloorHelpers(t *testing.T) {
	if got := nonNil(nil); got == nil || len(got) != 0 {
		t.Errorf("nonNil(nil) = %#v, want empty non-nil slice", got)
	}
	if got := nonNil([]string{"a"}); len(got) != 1 || got[0] != "a" {
		t.Errorf("nonNil = %v", got)
	}
	if got := nonNilPorts(nil); got == nil || len(got) != 0 {
		t.Errorf("nonNilPorts(nil) = %#v", got)
	}
	if got := nonNilPorts([]int{443}); len(got) != 1 || got[0] != 443 {
		t.Errorf("nonNilPorts = %v", got)
	}
	if deviationsOf(nil) != nil {
		t.Error("deviationsOf(nil) must be nil")
	}
	publishCheckpoint(context.Background(), checkpointDeps{}, "checkpoint_created", pgdb.Checkpoint{}, "t")

	if got := poCSandboxOS(context.Background(), sandbox.Config{OS: " Kali "}, true); got != "kali" {
		t.Errorf("poCSandboxOS(chosen) = %q, want kali", got)
	}
	if got := poCSandboxOS(context.Background(), sandbox.Config{}, false); got != "" {
		t.Errorf("poCSandboxOS(default) = %q, want empty", got)
	}
	if latestApprovalSince(context.Background(), exploitDeps{}, 1, "run_exploit", time.Now()) != nil {
		t.Error("latestApprovalSince without approvals must be nil")
	}
	if _, chosen, err := resolveNamedSandbox(exploitDeps{}, map[string]any{"sandbox": "nope"}); !chosen || err == nil {
		t.Errorf("resolveNamedSandbox(unknown) = chosen=%v err=%v", chosen, err)
	}

	registerExploitTools(exploitDeps{})
	registerPayloadTools(payloadDeps{})
	registerGenerateDetectionTool(nil, nil, nil, nil, nil, nil)
	registerPriorityTools(priorityDeps{})
	registerCheckpointTools(checkpointDeps{})
	registerSecretVaultTools(secretDeps{})
	registerVantageArtifactTools(nil, nil, nil)
	registerDetectionRulesTool(nil, nil, nil)
	registerArtifactLedgerTools(nil, nil, nil)
}

func TestContainsAndEmptyAllowlist(t *testing.T) {
	if !contains([]string{"a", "b"}, "b") || contains([]string{"a"}, "z") {
		t.Error("contains misclassifies")
	}
	t.Setenv("HARNESS_BEACON_LISTENER_HOSTS", "")
	if got := beaconListenerAllowlist(); got != nil {
		t.Errorf("empty env = %v, want nil", got)
	}
}

func TestCoverageFloorPureBranches(t *testing.T) {
	if _, ok := parseProbeObservation(toolH2Resilience, `[]`); ok {
		t.Error("parseProbeObservation accepted invalid h2-resilience shape")
	}
	if _, ok := parseProbeObservation(toolH2Smuggle, `[]`); ok {
		t.Error("parseProbeObservation accepted invalid h2-smuggle shape")
	}
	if _, ok := parseProbeObservation(toolGRPCFuzz, `[]`); ok {
		t.Error("parseProbeObservation accepted invalid grpc-fuzz shape")
	}
	d := detectionDeps{}
	if src, _, why := d.sourceFor(context.Background(), map[string]any{"source": "evaluated"}); src != nil || why == "" {
		t.Errorf("sourceFor evaluated without deps = %v, %q", src, why)
	}
	d.evaluated = evaluatedSource{}
	if src, name, why := d.sourceFor(context.Background(), map[string]any{"source": "evaluated"}); src == nil || name != detection.SourceEvaluated || why != "" {
		t.Errorf("sourceFor evaluated = %v, %q, %q", src, name, why)
	}

	report := gapReportFromPacks(map[string][]string{"tool": {"T1190", "T1046", "T1595"}}, map[string]pgdb.TechniqueCoverage{
		"T1190": {RuleCount: 2},
		"T1046": {RuleCount: 3},
		"T1595": {RuleCount: 3},
	})
	if len(report.Techniques) != 3 || report.Techniques[0].DetectionScore != 3 || report.Techniques[2].DetectionScore != 2 {
		t.Errorf("sorted gap report = %+v", report.Techniques)
	}

	srv := mcp.NewServer(zap.NewNop())
	registerPriorityTools(priorityDeps{server: srv})
	if res, _, err := srv.CallTool(context.Background(), mcp.ToolPrioritizeFinding, nil); err != nil || res == nil || !res.IsError {
		t.Errorf("prioritize_finding without stores = %+v, %v", res, err)
	}
	if res, _, err := srv.CallTool(context.Background(), mcp.ToolPrioritizeEngagement, nil); err != nil || res == nil || !res.IsError {
		t.Errorf("prioritize_engagement without stores = %+v, %v", res, err)
	}
}
